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
import gzip
import hashlib
import io
import ipaddress
import json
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
# All IPv4 changing country: at most 0.2% in 30 days (user-country), 1.9% in three months (DB-IP).
MAX_RANGES_CHANGE = 0.5  # far fewer / far more ranges than the database in use: held
MAX_MOVED = 0.10  # share of all IPv4 addresses that change country in one update: held
MAX_MOVED_30D = 0.05  # ... against the database in use 30 days ago
COUNTRY_MIN_CHANGE = {4: 2**16, 6: 2**96}  # a country's change below a /16 / a /32 (a usual ISP allocation): normal
# A country a rule uses that loses or gains more than `share` of an IP version in one update, or `share_30d` against
# the database in use 30 days ago (and at least COUNTRY_MIN_CHANGE), or `cap` / `cap_30d` or more whatever its size:
# held. IP versions without a cap are not checked per country. Replayed on public history of both sources, every
# country in use:
# - user-country, 60 daily updates and 33 30-day windows (October - December 2026): held only VG and SC (IPv4, small
#   offshore registrations that change often) and five small countries once each (IPv6); no large country.
# - DB-IP, 27 monthly releases (August 2024 - December 2026): releases move large parts of countries (GB -27% and CA
#   -26% of their IPv4, the US up to 3.1 /8s in one release). 30% and four /8s hold 5 of the 27 (VG twice, four small
#   countries once). Its IPv6 moves very large blocks between countries (DE, NL, BE lose 87 - 99% in a month): no share
#   or cap tells that from a wrong release, so DB-IP's IPv6 is checked by the ranges check only. One release a month:
#   the 30-day limits are the same.
COUNTRY_LIMITS: dict = {
    "user": {"share": 0.10, "share_30d": 0.20, "cap": {4: 2**24, 6: 2**108}, "cap_30d": {4: 2 * 2**24, 6: 2 * 2**108}},
    "dbip": {"share": 0.30, "share_30d": 0.30, "cap": {4: 4 * 2**24}, "cap_30d": {4: 4 * 2**24}},
}
SNAPSHOT_EVERY = 7 * 86400  # a reference copy of the per-country ranges at most this often
WINDOW = 30 * 86400


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def held_dir() -> str:
    return paths.GEO_DIR + ".held"


def held_file() -> str:
    """The record of a held database lives INSIDE the held directory: the build and its record move as one unit."""
    return held_dir() + "/meta.json"


def build_digest(directory: str) -> str:
    """SHA-256 over a built database (geo.db and every country file): what accept installs is exactly what was held."""
    h = hashlib.sha256()
    for rel in ["geo.db"] + sorted("cc/" + f for f in os.listdir(directory + "/cc")):
        h.update(rel.encode() + b"\0")
        with open(os.path.join(directory, rel), "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h.update(chunk)
    return h.hexdigest()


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


def _nets(cc_dir: str) -> dict:
    """{IP version: {country: merged intervals}} of a cc/ directory."""
    out: dict = {4: {}, 6: {}}
    for fn in os.listdir(cc_dir):
        if fn.endswith(".txt"):
            with open(os.path.join(cc_dir, fn)) as f:
                lines = [ln.strip() for ln in f if ln.strip()]
            for v in (4, 6):
                out[v][fn[:-4]] = listguard.intervals([ln for ln in lines if (":" in ln) == (v == 6)], v)
    return out


# ---- reference copies (the 30-day budget): <state>/list-history/geo/<time>.json.gz =
# {"source", "v4": {cc: [[a, b]]}, "v6": {cc: [[a, b]]}} (copies kept before 1.8.2 have no "v6")
def _history_dir() -> str:
    return paths.STATE_DIR + "/list-history/geo"


def _history_flag() -> str:
    """Written once a database was installed with this version: from then on the copies must be there."""
    return paths.STATE_DIR + "/geo_history"


def _snapshots() -> list:
    out = []
    with contextlib.suppress(OSError):
        for fn in os.listdir(_history_dir()):
            if fn.endswith(".json.gz") and fn[: -len(".json.gz")].isdigit():
                out.append((int(fn[: -len(".json.gz")]), os.path.join(_history_dir(), fn)))
    return sorted(out)


def _snapshot(nets, source: str, now: int, reset: bool = False) -> None:
    """Keep a reference copy of a database in use (`nets()`: its _nets; at most every SNAPSHOT_EVERY; `reset`: the
    only one)."""
    snaps = _snapshots()
    if reset:
        for _t, p in snaps:
            with contextlib.suppress(OSError):
                os.remove(p)
        snaps = []
    if snaps and now - snaps[-1][0] < SNAPSHOT_EVERY:
        return
    os.makedirs(_history_dir(), mode=0o700, exist_ok=True)
    data: dict = {"source": source}
    by_version = nets()
    for v in (4, 6):
        data[f"v{v}"] = {c: [[f"{x:x}", f"{y:x}"] for x, y in spans] for c, spans in by_version[v].items()}
    p = os.path.join(_history_dir(), f"{now}.json.gz")
    with open(p + ".tmp", "wb") as f:
        f.write(gzip.compress(json.dumps(data).encode(), mtime=0))
    os.replace(p + ".tmp", p)
    older = [x for x in _snapshots() if x[0] <= now - WINDOW - 86400]
    for _t, p_old in older[:-1]:  # keep one copy older than the window (the reference) and the newer ones
        with contextlib.suppress(OSError):
            os.remove(p_old)


def _reference(source: str, now: float):
    """{IP version: {country: intervals}} of the copy in use about 30 days ago (the oldest one when the history is
    younger), None when there is none (of this source) or it is unreadable. A copy kept before 1.8.2 has IPv4 only."""
    snaps = _snapshots()
    older = [x for x in snaps if x[0] <= now - WINDOW]
    pick = older[-1] if older else (snaps[0] if snaps else None)
    if not pick:
        return None
    try:
        with gzip.open(pick[1], "rt") as f:
            data = json.load(f)
        if data.get("source") != source:
            return None
        return {
            v: {c: [(int(x, 16), int(y, 16)) for x, y in spans] for c, spans in data[f"v{v}"].items()}
            for v in (4, 6)
            if v == 4 or f"v{v}" in data
        }
    except (OSError, ValueError, EOFError, TypeError, KeyError, AttributeError):
        return None


def _moved(old: dict, new: dict) -> tuple:
    """(IPv4 addresses that changed country - estimated from the per-country totals, all IPv4 addresses before)."""
    so = {c: listguard.size(v) for c, v in old.items()}
    sn = {c: listguard.size(v) for c, v in new.items()}
    return sum(abs(sn.get(c, 0) - so.get(c, 0)) for c in set(so) | set(sn)) // 2, sum(so.values())


def _addresses(count: int, version: int) -> str:
    return f"{count:,} IPv4 addresses" if version == 4 else f"{listguard.describe_space(count, 6)} of IPv6"


def _country_problem(old: dict, new: dict, watch: tuple, share: float, caps: dict, label: str) -> str:
    """A country a rule uses changes too much ("" = fine): per IP version in `caps` it loses, or gains, more than
    `share` of its addresses and at least COUNTRY_MIN_CHANGE, or `caps` or more whatever its size. Losses and gains are
    the country's own addresses before and after: wherever they went or came from."""
    allow, block = watch
    for code in sorted(allow | block):
        if code in allow and code in block:
            rule = "on allow-only and block rules"
        else:
            rule = "on an allow-only rule" if code in allow else "on a block rule"
        for v in sorted(caps):
            if v not in old:  # a copy kept before 1.8.2 (IPv4 only)
                continue
            before, after = old[v].get(code, []), new[v].get(code, [])
            size = listguard.size(before)
            common = listguard.overlap(before, after)
            for verb, count in (("loses", size - common), ("gains", listguard.size(after) - common)):
                if count >= COUNTRY_MIN_CHANGE[v] and (count > share * size or count >= caps[v]):
                    part = f"{100 * count / size:.0f}% of its IPv{v}" if size else f"it had no IPv{v}"
                    return f"{code} ({rule}) {verb} {_addresses(count, v)} ({part}{label})"
    return ""


def change_problem(new_dir: str, source: str, ranges: int, watch: tuple | None) -> str:
    """Why the database built in `new_dir` is held ("" = fine). Compared only with a database in use from the SAME
    source (none: the first download - nothing to compare; a switch of the source is the admin's own choice and starts
    a new baseline): per update, and against the copy in use about 30 days ago (the 30-day budget). The countries the
    rules use (`watch`: allow-only, block) are checked in both directions, IPv4 and IPv6, with COUNTRY_LIMITS[source]."""
    cur_source, _ = installed()
    cc_old, cc_new = paths.GEO_DIR + "/cc", new_dir + "/cc"
    if cur_source != source or not os.path.isdir(cc_old):
        return ""
    prev = _state("geo_ranges")
    if prev.isdigit() and int(prev) and not (1 - MAX_RANGES_CHANGE) * int(prev) <= ranges <= int(prev) / (1 - MAX_RANGES_CHANGE):
        return f"{ranges} ranges instead of {prev}"
    old, new = _nets(cc_old), _nets(cc_new)
    now = int(time.time())
    if not _snapshots() and not os.path.exists(_history_flag()):  # an install from before 1.8: the database in use
        _snapshot(lambda: old, source, now)  # is the first copy
    ref = _reference(source, now)
    problem = _geo_problem(old, new, ref, source, watch if watch is not None else (set(), set()))
    if problem and ref is not None:  # held: the database in use gets its weekly copy too, so a hold that only the
        _snapshot(lambda: old, source, now)  # 30-day comparison makes ends once that copy is 30 days old
    return problem


def _geo_problem(old: dict, new: dict, ref: dict | None, source: str, watch: tuple) -> str:
    limits = COUNTRY_LIMITS[source]
    moved, total = _moved(old[4], new[4])
    if total and moved > MAX_MOVED * total:
        return f"{moved:,} of {total:,} IPv4 addresses changed country"
    problem = _country_problem(old, new, watch, limits["share"], limits["cap"], "")
    if problem:
        return problem
    if ref is None:  # a damaged or lost history never widens the limit: held until an admin accepts
        return f"the copies in {_history_dir()} are missing or not readable (the 30-day budget)"
    moved, total = _moved(ref[4], new[4])
    if total and moved > MAX_MOVED_30D * total:
        return f"{moved:,} of {total:,} IPv4 addresses changed country compared with 30 days ago"
    return _country_problem(ref, new, watch, limits["share_30d"], limits["cap_30d"], ", compared with 30 days ago")


class Held(RuntimeError):
    pass


def hold(tmp_dir: str, meta: dict, problem: str) -> None:
    """Keep the built database for review (geo.held, with its record and the digest of the build inside, moved as one
    unit), keep the one in use, raise Held."""
    prev = held()
    now = int(time.time())
    since = listguard.when(prev.get("since"), now) or now
    record = dict(meta, problem=problem, time=now, since=int(since), build=build_digest(tmp_dir))
    with open(tmp_dir + "/meta.json", "w") as f:
        json.dump(record, f)
    old = held_dir() + ".old"
    shutil.rmtree(old, ignore_errors=True)
    if os.path.exists(held_dir()):
        os.rename(held_dir(), old)
    os.rename(tmp_dir, held_dir())
    shutil.rmtree(old, ignore_errors=True)
    raise Held(
        "{} {}: update held - {}; the database in use is kept and the next download is checked again".format(
            SOURCES[meta["source"]]["name"], meta["version"], problem
        )
    )


def install(new_dir: str, meta: dict) -> None:
    switched = installed()[0] not in ("", meta["source"])
    accepted = new_dir == held_dir()  # an admin accepted a held database: the 30-day budget starts again from it
    with contextlib.suppress(OSError):
        os.remove(new_dir + "/meta.json")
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
    with contextlib.suppress(OSError):  # the record of a hold before 1.8 (kept outside the held directory)
        os.remove(paths.STATE_DIR + "/geo_held.json")
    now = int(time.time())
    if switched:  # a new baseline: shown in Settings; the budget history starts again
        write_json_atomic(paths.STATE_DIR + "/geo_baseline.json", {"time": now, "source": meta["source"]}, mode=0o644)
    _snapshot(lambda: _nets(paths.GEO_DIR + "/cc"), meta["source"], now, reset=switched or accepted)
    with open(_history_flag(), "w") as f:
        f.write("1")


def baseline() -> dict:
    """{"time", "source"} of the last source switch (a new baseline, not compared with anything) or {}."""
    b = read_json(paths.STATE_DIR + "/geo_baseline.json", {})
    return b if isinstance(b, dict) and isinstance(b.get("time"), int) and b.get("source") in SOURCES else {}


def accept(sha256: str) -> str:
    """Apply the held database an admin reviewed (bound to the SHA-256 of its download, and to the build itself).
    Raises RuntimeError."""
    from .anon import lists_lock

    with lists_lock():
        h = held()
        if not h:
            raise RuntimeError("No country database is held (a later update may have been applied by itself)")
        if not sha256 or sha256.strip().lower() != str(h["sha256"]).lower():
            raise RuntimeError("The held country database changed since you looked at it - review it again")
        if installed()[0] not in ("", h.get("source")):
            raise RuntimeError("The country database source was switched since - nothing to accept")
        if build_digest(held_dir()) != h.get("build"):
            raise RuntimeError("The held country database does not match its record - not applied")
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
