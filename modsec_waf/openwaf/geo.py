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

import contextlib
import csv
import hashlib
import gzip
import io
import ipaddress
import os
import shutil
import sqlite3
import time
from contextlib import closing
from functools import lru_cache

from . import listcheck, listguard, paths
from .util import (
    LockTimeout,
    TLSVerifyError,
    http_get,
    log,
    pop_log_arg,
    read_json,
    redirect_output,
    tls_source,
    write_json_atomic,
)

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


def build(ym: str, text: str, source: str = "dbip", watch: tuple | None = None, accept: bool = False) -> None:
    """Build the lookup DB and per-country files from start,end,cc CSV and put them in use - unless the update changes
    far more than normal (change_problem): then it is held (Held raised, the database in use is kept). `watch`:
    (countries on allow lists, countries on block lists)."""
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
    meta = {"version": ym, "source": source, "ranges": n, "countries": len(files), "sha256": digest(text)}
    problem = change_problem(tmp_dir, source, n, watch) if not accept else ""
    if problem:
        hold(tmp_dir, meta, problem)
    install(tmp_dir, meta)
    log("Built {} ranges for {} countries ({} {})".format(n, len(files), SOURCES[source]["name"], ym))


# ---------------------------------------------------------------- holds (see listguard for the network lists)
# Calibrated on ip-location-db user-country (daily, 2026-06..12) and DB-IP Lite (monthly, 2025-02..2026-12): the share
# of a country's IPv4 addresses one update removes is below 1% (p99) for countries of a million addresses or more, but
# real updates move up to 27% of a large country (DB-IP, GB in one month) and 73% of a small one (user-country, VG).
COUNTRY_MAX_SHARE = 0.10  # a country in use loses (allow lists) or gains (block lists) more than this share ...
COUNTRY_MIN_ADDRESSES = 65536  # ... and at least this many IPv4 addresses: held
MAX_RANGES_CHANGE = 0.5  # far fewer / far more ranges than the database in use: held
MAX_MOVED = 0.10  # share of all IPv4 addresses that change country: held


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def held_dir() -> str:
    return paths.GEO_DIR + ".held"


def held_file() -> str:
    return paths.STATE_DIR + "/geo_held.json"


def held() -> dict:
    """{"version", "source", "sha256", "problem", "since", "time", ...} of a held database, {} when none."""
    h = read_json(held_file(), {})
    return h if isinstance(h, dict) and h.get("sha256") and os.path.isdir(held_dir()) else {}


def watched(cfg: dict, sites: dict) -> tuple:
    """(countries some rule allows only, countries some rule blocks) - global and per site."""
    from . import countries

    allow: set = set()
    block: set = set()
    rules = [countries.global_rule(cfg)] + [(e["mode"], e["list"]) for e in countries.site_overrides(cfg, sites).values()]
    for mode, codes in rules:
        (allow if mode == "allow" else block if mode == "block" else set()).update(codes)
    return allow, block


def _v4(cc_dir: str, code: str) -> list:
    try:
        with open(os.path.join(cc_dir, code + ".txt")) as f:
            return listguard.intervals([ln.strip() for ln in f if ln.strip() and ":" not in ln], 4)
    except OSError:
        return []


def _v4_sizes(cc_dir: str) -> dict:
    out = {}
    for fn in os.listdir(cc_dir):
        if fn.endswith(".txt"):
            out[fn[:-4]] = listguard.size(_v4(cc_dir, fn[:-4]))
    return out


def change_problem(new_dir: str, source: str, ranges: int, watch: tuple | None) -> str:
    """Why the database built in `new_dir` is held ("" = fine). Compared only with a database in use from the SAME
    source (none: the first download - nothing to compare; a switch of the source is the admin's own choice)."""
    cur_source, _ = installed()
    cc_old, cc_new = paths.GEO_DIR + "/cc", new_dir + "/cc"
    if cur_source != source or not os.path.isdir(cc_old):
        return ""
    prev = _state("geo_ranges")
    if prev.isdigit() and int(prev) and not (1 - MAX_RANGES_CHANGE) * int(prev) <= ranges <= int(prev) / (1 - MAX_RANGES_CHANGE):
        return f"{ranges} ranges instead of {prev}"
    old_sizes, new_sizes = _v4_sizes(cc_old), _v4_sizes(cc_new)
    moved = sum(abs(new_sizes.get(c, 0) - old_sizes.get(c, 0)) for c in set(old_sizes) | set(new_sizes)) // 2
    total = sum(old_sizes.values())
    if total and moved > MAX_MOVED * total:
        return f"{moved:,} of {total:,} IPv4 addresses changed country"
    allow, block = watch if watch is not None else (set(), set())
    for code, which in sorted([(c, "allow") for c in allow] + [(c, "block") for c in block]):
        before, after = _v4(cc_old, code), _v4(cc_new, code)
        size = listguard.size(before)
        common = listguard.overlap(before, after)
        change = size - common if which == "allow" else listguard.size(after) - common
        if size and change >= COUNTRY_MIN_ADDRESSES and change > COUNTRY_MAX_SHARE * size:
            verb = "loses" if which == "allow" else "gains"
            return (
                f"{code} (on an allow list) {verb} {change:,} of its {size:,} IPv4 addresses ({100 * change / size:.0f}%)"
                if which == "allow"
                else f"{code} (on a block list) {verb} {change:,} IPv4 addresses ({100 * change / size:.0f}% of its {size:,})"
            )
    return ""


class Held(RuntimeError):
    pass


def hold(tmp_dir: str, meta: dict, problem: str) -> None:
    """Keep the built database for review (geo.held), keep the one in use, raise Held."""
    shutil.rmtree(held_dir(), ignore_errors=True)
    os.rename(tmp_dir, held_dir())
    prev = held()
    now = int(time.time())
    since = listguard.when(prev.get("since"), now) or now
    write_json_atomic(held_file(), dict(meta, problem=problem, time=now, since=int(since)), mode=0o644)
    raise Held(
        "{} {}: update held - {}; the database in use is kept and the next download is checked again".format(
            SOURCES[meta["source"]]["name"], meta["version"], problem
        )
    )


def install(new_dir: str, meta: dict) -> None:
    old = paths.GEO_DIR + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(paths.GEO_DIR):
        os.rename(paths.GEO_DIR, old)
    os.rename(new_dir, paths.GEO_DIR)
    shutil.rmtree(old, ignore_errors=True)
    os.makedirs(paths.STATE_DIR, exist_ok=True)
    for name, value in (("geo_version", meta["version"]), ("geo_source", meta["source"]), ("geo_ranges", meta["ranges"])):
        with open(f"{paths.STATE_DIR}/{name}", "w") as f:
            f.write(str(value))
    if new_dir != held_dir():  # a normal update ends a hold
        shutil.rmtree(held_dir(), ignore_errors=True)
    with contextlib.suppress(OSError):
        os.remove(held_file())


def accept(sha256: str) -> str:
    """Apply the held database an admin reviewed (bound to the SHA-256 of its download). Raises RuntimeError."""
    from .anon import lists_lock

    with lists_lock():
        h = held()
        if not h:
            raise RuntimeError("No country database is held (a later update may have been applied by itself)")
        if not sha256 or sha256.strip().lower() != str(h["sha256"]).lower():
            raise RuntimeError("The held country database changed since you looked at it - review it again")
        if installed()[0] not in ("", h.get("source")):
            raise RuntimeError("The country database source was switched since - nothing to accept")
        install(held_dir(), h)
        log("Held country database accepted ({} {}, sha256 {})".format(h.get("source"), h.get("version"), h["sha256"]))
        src = str(h.get("source") or "")
        return "{} {}".format(SOURCES.get(src, {}).get("name", src), h.get("version"))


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


def update(source: str, force: bool = False, watch: tuple | None = None) -> bool:
    """Download + build `source` if needed. Raises on failure (the database in use is kept)."""
    if source not in SOURCES:
        raise RuntimeError("Unknown country database: " + source)
    cur_source, cur_version = installed()
    have = cur_version if (cur_source == source and not force) else ""
    version, text = DOWNLOAD[source](have)
    if text is None:
        log("{} {} is already the newest version".format(SOURCES[source]["name"], version))
        return False
    if watch is None:
        try:
            from . import config, panel

            watch = watched(config.load(), panel.sites())
        except Exception as e:  # noqa: BLE001 - without the countries in use, only the whole-database checks run
            log(f"countries in use unknown ({e}) - only the whole-database checks run")
    build(version, text, source, watch)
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
        from .anon import lists_lock

        source = config.load().get("geo_source", "dbip")
        log("HTTPS downloads use the CA certificates from " + tls_source())
        try:
            with lists_lock():  # one list update at a time
                updated = update(source, force="--force" in argv)
            if updated:
                regenerate_config()
            _write_error("")
            log("Done")
        except LockTimeout:
            log("Another list update is running - try again when it is done")
            return 1
        except Exception as e:
            _write_error("{}: {}".format(SOURCES.get(source, {}).get("name", source), e))
            log(f"ERROR: {e} - the country database in use was kept")
            return 1
    elif len(argv) > 2 and argv[1] == "lookup":
        print(lookup(argv[2]))
    else:
        print(__doc__)
    return 0
