# SPDX-License-Identifier: Apache-2.0
"""Country database. The user chooses the source (cfg["geo_source"]); there is no automatic fallback between them.

dbip  "IP to Country Lite" by DB-IP (https://db-ip.com), CC BY 4.0, new version monthly.
user  "user-country" from ip-location-db (https://github.com/sapics/ip-location-db), public domain (PDDL),
      rebuilt daily from BGP routing data and network operators' geofeeds (e.g. Apple iCloud Private Relay).

update [--force]  download the chosen source when there is a newer version (or the source was changed),
                  build the lookup DB and per-country CIDR lists, then re-apply the WAF config.
                  A failed download keeps the database that is in use and records the error.
lookup IP
"""

from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import os
import shutil
import sqlite3
import time
from contextlib import closing
from functools import lru_cache

from . import listcheck, paths
from .util import LockTimeout, TLSVerifyError, http_get, log, pop_log_arg, redirect_output, tls_source

# lookup() state: the open read-only database and the (inode, mtime) it belongs to
_db = None
_stamp = None
URL = "https://download.db-ip.com/free/dbip-country-lite-{}.csv.gz"
UC_URL = "https://github.com/sapics/ip-location-db/releases/download/latest/user-country-ipv{}.csv"
SOURCES = {
    "dbip": {
        "name": "DB-IP Lite",
        "credit": "IP Geolocation by DB-IP",
        "link": "https://db-ip.com",
        "license": "CC BY 4.0",
        "updates": "monthly",
    },
    "user": {
        "name": "ip-location-db user-country",
        "credit": "ip-location-db (user-country)",
        "link": "https://github.com/sapics/ip-location-db",
        "license": "public domain (PDDL)",
        "updates": "daily",
    },
}


def geo_db() -> str:
    return paths.GEO_DIR + "/geo.db"


def _months():
    t = time.gmtime()
    y, m = t.tm_year, t.tm_mon
    out = []
    for _ in range(3):
        out.append(f"{y:04d}-{m:02d}")
        m -= 1
        if m == 0:
            y, m = y - 1, 12
    return out


def _get(url, method="GET"):
    return http_get(url, timeout=180, method=method)


def download_dbip(have: str = "") -> tuple:
    """Return (version, csv text) of the newest DB-IP month, or (version, None) when that month is already built."""
    for ym in _months():
        if ym == have:
            return ym, None
        url = URL.format(ym)
        log("Downloading " + url)
        try:
            data, _ = _get(url)
            if len(data) > 1000000:
                return ym, gzip.decompress(data).decode("utf-8")
        except TLSVerifyError:
            raise  # the same for every month: say what to do (Settings shows this message)
        except Exception as e:
            log(f"  failed: {e}")
    raise RuntimeError("Could not download the DB-IP country database")


def download_user(have: str = "") -> tuple:
    """Return (version, csv text) of ip-location-db user-country (IPv4 + IPv6); version = file date (YYYY-MM-DD)."""
    _, modified = _get(UC_URL.format(4), method="HEAD")  # just the date: no download when nothing changed
    try:
        version = time.strftime("%Y-%m-%d", time.strptime(modified, "%a, %d %b %Y %H:%M:%S %Z"))
    except ValueError:
        version = time.strftime("%Y-%m-%d %H:%M")
    if version == have:
        return version, None
    parts = []
    for v in (4, 6):
        url = UC_URL.format(v)
        log("Downloading " + url)
        data, _ = _get(url)
        if len(data) < 1000000:
            raise RuntimeError(f"{url} is too small ({len(data)} bytes)")
        parts.append(data.decode("utf-8"))
    return version, "\n".join(parts)


DOWNLOAD = {"dbip": download_dbip, "user": download_user}


def build(ym: str, text: str, source: str = "dbip") -> None:
    tmp_dir = paths.GEO_DIR + ".new"
    shutil.rmtree(tmp_dir, ignore_errors=True)
    os.makedirs(tmp_dir + "/cc")
    with closing(sqlite3.connect(tmp_dir + "/geo.db")) as db:
        db.executescript(
            "CREATE TABLE v4(start INTEGER PRIMARY KEY, stop INTEGER, cc TEXT);"
            "CREATE TABLE v6(start TEXT PRIMARY KEY, stop TEXT, cc TEXT);"
        )
        files: dict = {}
        n = 0
        rows4, rows6 = [], []
        rejected = []
        for row in csv.reader(io.StringIO(text)):
            if len(row) < 3:
                continue
            s, e, cc = row[0].strip(), row[1].strip(), row[2].strip().upper()
            if not cc or cc == "ZZ" or len(cc) != 2 or not cc.isalpha():
                continue
            try:
                a, b = ipaddress.ip_address(s), ipaddress.ip_address(e)
            except ValueError:
                continue
            if a.version != b.version or int(a) > int(b):
                continue
            whole: list = list(ipaddress.summarize_address_range(a, b))  # type: ignore[arg-type]
            if any(x.prefixlen < listcheck.MIN_GEO_PREFIX[x.version] for x in whole):
                rejected.append(f"{s}-{e} {cc} (too wide)")  # a filler row, not a real allocation: dropped
                continue
            kept = [part for x in whole for part in listcheck.clip(x)]  # special space is cut out, the rest is kept
            if kept != whole:
                rejected.append(f"{s}-{e} {cc} (special address space cut out)")
            accepted = [str(x.network_address) if x.prefixlen == x.max_prefixlen else str(x) for x in kept]
            if not accepted:
                continue
            for x in (ipaddress.ip_network(n) for n in accepted):  # the lookup holds exactly what the files hold
                first, last = x.network_address, x.broadcast_address
                if x.version == 4:
                    rows4.append((int(first), int(last), cc))
                else:
                    rows6.append((f"{int(first):032x}", f"{int(last):032x}", cc))
            f = files.get(cc)
            if f is None:
                f = files[cc] = open(f"{tmp_dir}/cc/{cc}.txt", "w")  # noqa: SIM115 - one file per country, closed below
            f.write("".join(x + "\n" for x in accepted))
            n += 1
            if len(rows4) > 50000:
                db.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
                rows4 = []
            if len(rows6) > 50000:
                db.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
                rows6 = []
        db.executemany("INSERT OR REPLACE INTO v4 VALUES (?,?,?)", rows4)
        db.executemany("INSERT OR REPLACE INTO v6 VALUES (?,?,?)", rows6)
        db.commit()
    for f in files.values():
        f.close()
    if rejected:
        log(listcheck.describe("country database", rejected))
    if n < 100000:
        raise RuntimeError(f"Database looks incomplete ({n} ranges)")
    os.chmod(tmp_dir, 0o755)
    old = paths.GEO_DIR + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(paths.GEO_DIR):
        os.rename(paths.GEO_DIR, old)
    os.rename(tmp_dir, paths.GEO_DIR)
    shutil.rmtree(old, ignore_errors=True)
    os.makedirs(paths.STATE_DIR, exist_ok=True)
    with open(paths.STATE_DIR + "/geo_version", "w") as f:
        f.write(ym)
    with open(paths.STATE_DIR + "/geo_source", "w") as f:
        f.write(source)
    log("Built {} ranges for {} countries ({} {})".format(n, len(files), SOURCES[source]["name"], ym))


def _state(name):
    try:
        with open(f"{paths.STATE_DIR}/{name}") as f:
            return f.read().strip()
    except OSError:
        return ""


def installed() -> tuple:
    """(source, version) of the database that is built and in use; source "dbip" for databases built before 1.5."""
    version = _state("geo_version")
    return (_state("geo_source") or "dbip") if version else "", version


def last_error() -> str:
    return _state("geo_error")


def update(source: str, force: bool = False) -> bool:
    """Download + build `source` if needed. Raises on failure (the database in use is kept)."""
    if source not in SOURCES:
        raise RuntimeError("Unknown country database: " + source)
    cur_source, cur_version = installed()
    have = cur_version if (cur_source == source and not force) else ""
    version, text = DOWNLOAD[source](have)
    if text is None:
        log("{} {} is already the newest version".format(SOURCES[source]["name"], version))
        return False
    build(version, text, source)
    return True


def lookup(ip: str) -> str:
    """Country code of an IP. Notices a rebuilt database (the panel process lives across rebuilds)."""
    global _db, _stamp
    try:
        st = os.stat(geo_db())
        stamp = (st.st_ino, st.st_mtime)
    except OSError:
        stamp = None
    if stamp != _stamp:
        _stamp = stamp
        if _db is not None:
            _db.close()
            _db = None
        _lookup.cache_clear()
    return _lookup(ip)


@lru_cache(maxsize=50000)
def _lookup(ip):
    if not ip or not os.path.exists(geo_db()):
        return ""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    if a.is_private or a.is_loopback:
        return "LAN"
    try:
        db = _conn()
        if a.version == 4:
            r = db.execute("SELECT stop, cc FROM v4 WHERE start<=? ORDER BY start DESC LIMIT 1", (int(a),)).fetchone()
            return r[1] if r and int(a) <= r[0] else ""
        k = f"{int(a):032x}"
        r = db.execute("SELECT stop, cc FROM v6 WHERE start<=? ORDER BY start DESC LIMIT 1", (k,)).fetchone()
        return r[1] if r and k <= r[0] else ""
    except sqlite3.Error:
        return ""


def _conn():
    global _db
    if _db is None:
        _db = sqlite3.connect(f"file:{geo_db()}?mode=ro", uri=True, timeout=10)
    return _db


def write_error(msg: str) -> None:
    """Record the last update error ('' = the last update worked); shown on the Settings page."""
    _write_error(msg)


def _write_error(msg):
    os.makedirs(paths.STATE_DIR, exist_ok=True)
    with open(paths.STATE_DIR + "/geo_error", "w") as f:
        f.write(msg)


def in_use(cfg: dict, sites: dict) -> bool:
    """Is a country rule (global or per site) in use, i.e. does a new database change the generated config?"""
    from . import countries

    return countries.global_rule(cfg)[0] != "off" or any(
        e["mode"] != "off" for e in countries.site_overrides(cfg, sites).values()
    )


def regenerate_config() -> bool:
    """Re-apply the WAF config so country lists pick up the new database - when any country rule (global or per
    site) is in use; per-site rules keep their own copy of the lists."""
    from . import config, engine, panel

    try:
        with config.lock():
            cfg = config.load()
            sites = panel.sites()
            if not in_use(cfg, sites):
                return False
            r = engine.apply(cfg, sites)
    except LockTimeout:
        log("Re-apply skipped: another change is being applied (the next change or daily run picks up the new lists)")
        return False
    log("Config regenerated: {}".format(r.get("msg")))
    return True


def main(argv: list) -> int:
    argv = list(argv)
    log_file = pop_log_arg(argv)
    if log_file:
        redirect_output(log_file)
    if len(argv) > 1 and argv[1] == "update":
        from . import config

        source = config.load().get("geo_source", "dbip")
        log("HTTPS downloads use the CA certificates from " + tls_source())
        try:
            if update(source, force="--force" in argv):
                regenerate_config()
            _write_error("")
            log("Done")
        except Exception as e:
            _write_error("{}: {}".format(SOURCES.get(source, {}).get("name", source), e))
            log(f"ERROR: {e} - the country database in use was kept")
            return 1
    elif len(argv) > 2 and argv[1] == "lookup":
        print(lookup(argv[2]))
    else:
        print(__doc__)
    return 0
