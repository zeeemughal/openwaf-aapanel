# SPDX-License-Identifier: Apache-2.0
"""Audit log collector.

Reads the ModSecurity JSON audit log incrementally and stores one row per transaction in SQLite.
Runs every minute from cron (lib/collector.py) and on demand when the panel shows logs.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import logging
import os
import re
import sqlite3
import time
import zlib
from contextlib import closing
from typing import BinaryIO, Callable, Iterator, NamedTuple
from datetime import datetime

from . import paths
from .util import open_nofollow, read_json, write_json_atomic

LOG = logging.getLogger("openwaf.collector")

STATE_FILE = paths.STATE_DIR + "/collector.json"
LOCK_FILE = paths.STATE_DIR + "/collector.lock"
SCHEMA_VERSION = 3
ROTATE_BYTES = 20 * 1024 * 1024
MAX_BODY = 64 * 1024
SEVERITY_POINTS = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
SEVERITY_NUM = {
    "0": "EMERGENCY",
    "1": "ALERT",
    "2": "CRITICAL",
    "3": "ERROR",
    "4": "WARNING",
    "5": "NOTICE",
    "6": "INFO",
    "7": "DEBUG",
}
BODY_LIMIT_MSG = "larger than the configured limit"
SUMMARY_IDS = {"949110", "959100", "980170", "980099", "949111", "959101", "200002"}

CATEGORY_TAGS = [
    ("modsec_waf/ip-block", "IP block list"),
    ("modsec_waf/country", "Country block"),
    ("modsec_waf/direct-ip", "Direct IP access"),
    ("modsec_waf/anon-tor", "Tor"),
    ("modsec_waf/anon-vpn", "VPN"),
    ("modsec_waf/anon-datacenter", "Datacenter"),
    ("modsec_waf/access", "Access rule"),
    ("modsec_waf/ratelimit", "Rate limit"),
    ("modsec_waf/cc", "CC attack"),
    ("attack-sqli", "SQL injection"),
    ("attack-xss", "XSS"),
    ("attack-rce", "Remote code execution"),
    ("attack-lfi", "Local file inclusion"),
    ("attack-rfi", "Remote file inclusion"),
    ("attack-injection-php", "PHP injection"),
    ("language-php", "PHP injection"),
    ("attack-injection-java", "Java attack"),
    ("language-java", "Java attack"),
    ("attack-fixation", "Session fixation"),
    ("attack-ssrf", "SSRF"),
    ("attack-injection-generic", "Generic injection"),
    ("attack-generic", "Generic injection"),
    ("attack-multipart-header", "Protocol attack"),
    ("attack-protocol", "Protocol attack"),
    ("attack-reputation-scanner", "Scanner"),
    ("attack-disclosure", "Data leakage"),
    ("platform-multi", None),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  uid TEXT UNIQUE,
  ts INTEGER,
  site TEXT, ip TEXT, country TEXT, method TEXT, uri TEXT, status INTEGER,
  action TEXT, category TEXT, rule_id TEXT, rule_msg TEXT, rule_ids TEXT,
  score INTEGER, ua TEXT, detail BLOB);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip, ts);
CREATE INDEX IF NOT EXISTS ev_site ON events(site, ts);
CREATE INDEX IF NOT EXISTS ev_action ON events(action, ts);
"""

MSG_FIELD_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')
TARGET_RE = re.compile(
    r"\b((?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|"
    r"REQUEST_HEADERS_NAMES|FILES|FILES_NAMES|XML|REQUEST_BODY|REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING)"
    r"(?::[A-Za-z0-9_\-\.\[\]/@]+)?)"
)


def open_db(path: str | None = None) -> sqlite3.Connection:
    path = path or paths.DB_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fresh = not os.path.exists(path)
    db = sqlite3.connect(path, timeout=30)
    if fresh:
        db.execute("PRAGMA auto_vacuum=INCREMENTAL")  # must be set before the first table exists
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def clear_events() -> None:
    """Delete every stored event and give the space back."""
    with closing(open_db()) as db:
        db.execute("DELETE FROM events")
        db.commit()
        db.execute("VACUUM")


def db_size(path: str | None = None) -> int:
    """Bytes used by the log database including its WAL file."""
    path = path or paths.DB_FILE
    total = 0
    for p in (path, path + "-wal"):
        with contextlib.suppress(OSError):
            total += os.path.getsize(p)
    return total


def enforce_size(db: sqlite3.Connection, max_bytes: int) -> int:
    """Delete the oldest events until the database fits in max_bytes (90% target). Returns rows deleted."""
    page_size = db.execute("PRAGMA page_size").fetchone()[0]
    pages = db.execute("PRAGMA page_count").fetchone()[0]
    free = db.execute("PRAGMA freelist_count").fetchone()[0]
    used = (pages - free) * page_size
    if max_bytes <= 0 or used <= max_bytes:
        return 0
    rows = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    if not rows:
        return 0
    keep = int(rows * (max_bytes * 0.9) / used)
    drop = max(rows - keep, 1)
    db.execute("DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY ts, id LIMIT ?)", (drop,))
    db.commit()
    db.execute("PRAGMA incremental_vacuum").fetchall()  # frees one page per result row: read them all
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return drop


def load_config() -> dict:
    """The settings the collector needs (raw, without defaults) plus the site-modes map from the last apply."""
    cfg = read_json(paths.CONFIG_FILE)
    cfg["_modes"] = read_json(paths.MODES_FILE, None) or {"global": cfg.get("mode", "detect"), "hosts": {}}
    return cfg


def site_mode(cfg: dict, host: str) -> str:
    """Effective CRS mode (block|detect) for a host, from the map the plugin writes on every apply."""
    m = cfg.get("_modes") or {}
    return (m.get("hosts") or {}).get((host or "").lower(), m.get("global") or cfg.get("mode", "detect"))


def parse_messages(messages: list | None) -> list:
    out = []
    for m in messages or []:
        if not isinstance(m, str):
            continue
        fields = {}
        tags = []
        for k, v in MSG_FIELD_RE.findall(m):
            v = v.replace('\\"', '"')
            if k == "tag":
                tags.append(v)
            elif k not in fields:
                fields[k] = v
        first = m.find(" [")
        prefix = m[:first] if first > 0 else m
        sev = fields.get("severity", "")
        sev = SEVERITY_NUM.get(sev, sev)
        out.append(
            {
                "id": fields.get("id", ""),
                "msg": fields.get("msg", prefix[:200]),
                "data": fields.get("data", ""),
                "severity": sev,
                "tags": tags,
                "file": os.path.basename(fields.get("file", "")),
                "match": prefix[:500],
                "pl": next((t.split("/")[-1] for t in tags if t.startswith("paranoia-level/")), ""),
            }
        )
    return out


def suggest_targets(entry: dict) -> list:
    """Candidate exclusion targets (e.g. ARGS:comment) found in the matched rule messages."""
    found = []
    for m in (entry.get("audit_data", {}) or {}).get("messages", []) or []:
        if not isinstance(m, str):
            continue
        for t in TARGET_RE.findall(m):
            if t not in found and not t.startswith("TX"):
                found.append(t)
    return found[:10]


def categorize(msgs: list) -> str:
    tags = [t for m in msgs for t in m["tags"]]
    for tag, name in CATEGORY_TAGS:
        if name and tag in tags:
            return name
    for m in msgs:
        if m["id"].startswith("92"):
            return "Protocol violation"
        if m["id"].startswith("913"):
            return "Scanner"
    return "Other"


class Classification(NamedTuple):
    """What classify() decides for one audit-log entry."""

    action: str  # blocked | monitored | server | counted | logged (see below)
    category: str  # e.g. "SQL injection", "Rate limit"
    rule_id: str  # the rule that describes the event best
    rule_msg: str
    rule_ids: str  # all matched rule ids, comma separated
    score: int  # highest of inbound / outbound anomaly score


# action values stored in the DB:
#   blocked   - stopped by ModSecurity
#   monitored - matched/over the threshold but LET THROUGH (site in monitor mode, or the WAF did not act)
#   server    - over the threshold, not intercepted by the WAF, but the web server itself rejected it (e.g. aaPanel's
#               "deny .env/.git" <Files> rule answers 403 before ModSecurity's blocking phase runs)
#   counted   - rate-limit rule in Count mode (log only, by design)
#   logged    - matched rules below the threshold (stored only when "low-score events" is on)
def classify(entry: dict, cfg: dict) -> Classification:
    ad = entry.get("audit_data", {}) or {}
    msgs = parse_messages(ad.get("messages", []))
    action = ad.get("action", {}) or {}
    status = int((entry.get("response") or {}).get("status") or 0)
    # request body over SecRequestBodyLimit / SecRequestBodyNoFilesLimit: rejected by the engine itself (413), no rule id
    too_large = status == 413 and any(BODY_LIMIT_MSG in m["msg"] for m in msgs)
    intercepted = bool(action.get("intercepted")) or too_large
    real = [m for m in msgs if m["id"] and m["id"] not in SUMMARY_IDS]
    plugin_hit = any(m["id"].startswith("41") for m in real)
    in_score = 0
    out_score = 0
    for m in real:
        try:
            i = int(m["id"])
        except ValueError:
            continue
        pts = SEVERITY_POINTS.get(m["severity"].upper(), 0)
        if 911000 <= i < 949000:
            in_score += pts
        elif 950000 <= i < 959000:
            out_score += pts
    rate_hit = any("modsec_waf/ratelimit" in m["tags"] for m in real)
    host = header((entry.get("request") or {}).get("headers"), "host").lower().split(":")[0]
    thr_in = int(((cfg.get("_modes") or {}).get("thresholds") or {}).get(host) or cfg.get("inbound_threshold", 5) or 5)
    thr_out = int(cfg.get("outbound_threshold", 4) or 4)
    if intercepted:
        act = "blocked"
    elif rate_hit:
        act = "counted"
    elif in_score >= thr_in or out_score >= thr_out or plugin_hit:
        # Protection mode but not intercepted, and the web server itself refused it (e.g. aaPanel's .env/.git rule)
        server_refused = site_mode(cfg, host) != "detect" and 400 <= status < 500 and status != 404
        act = "server" if server_refused else "monitored"
    else:
        act = "logged"
    pool = real
    if intercepted and not real:
        top: dict = {"id": "", "msg": (action.get("message") or "")[:200], "tags": []}
        for m in msgs:
            if m["id"] in ("949110", "959100"):
                top = m
    else:
        # when the request was blocked, describe it by the rule that blocked it: a plugin rule (41xxxxx) or, for the
        # OWASP anomaly block (949110/959100), the strongest OWASP rule - not a plugin rule that only logged (monitor)
        blocker = next((m["id"] for m in msgs if m["match"].startswith("Access denied")), "")
        if intercepted and blocker.startswith("41"):
            pool = [m for m in real if m["id"] == blocker] or real
        elif intercepted and blocker in ("949110", "959100"):
            pool = [m for m in real if not m["id"].startswith("41")] or real

        def rank(m):
            return (SEVERITY_POINTS.get(m["severity"].upper(), 0), 1 if m["id"].startswith("41") else 0)

        top = max(pool, key=rank) if pool else (msgs[0] if msgs else {"id": "", "msg": "", "tags": []})
    if too_large:
        top = next(m for m in msgs if BODY_LIMIT_MSG in m["msg"])
        return Classification(act, "Request body too large", "", top["msg"], "", 0)
    cat = categorize([top] if top.get("tags") else []) if top.get("tags") else ""
    if not cat or cat == "Other":
        cat = categorize(pool or msgs)
    if cat == "Other" and re.search(r"\bIP:rl[a-z0-9]+_(?:c|ban)\b", (action.get("message") or ""), re.I):
        cat = "Rate limit"  # repeat hit of a rate rule (no rule message by design)
    ids = []
    for m in real:
        if m["id"] not in ids:
            ids.append(m["id"])
    return Classification(act, cat, top.get("id", ""), top.get("msg", ""), ",".join(ids), max(in_score, out_score))


def header(headers: dict | None, name: str) -> str:
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v if isinstance(v, str) else str(v)
    return ""


def parse_time(s: str) -> int:
    try:
        return int(datetime.strptime(s, "%d/%b/%Y:%H:%M:%S.%f %z").timestamp())
    except Exception:
        try:
            return int(datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").timestamp())
        except Exception:
            return int(time.time())


def store(db: sqlite3.Connection, entry: dict, cfg: dict, geo_lookup: Callable[[str], str]) -> bool:
    tr = entry.get("transaction", {}) or {}
    req = entry.get("request", {}) or {}
    resp = entry.get("response", {}) or {}
    uid = tr.get("transaction_id") or tr.get("id") or ""
    act, cat, rid, rmsg, rids, score = classify(entry, cfg)
    if act == "logged" and not cfg.get("log_lowscore"):
        return False
    line = req.get("request_line", "") or ""
    parts = line.split(" ")
    method = parts[0] if parts else ""
    uri = parts[1] if len(parts) > 1 else ""
    host = header(req.get("headers"), "host").lower().split(":")[0] if header(req.get("headers"), "host") else ""
    ip = tr.get("remote_address", "")
    body = req.get("body")
    if isinstance(body, list):
        body = "\n".join(x if isinstance(x, str) else json.dumps(x) for x in body)
    if isinstance(body, str) and len(body) > MAX_BODY:
        body = body[:MAX_BODY] + "\n... [truncated]"
    detail = {
        "transaction": tr,
        "request": {"request_line": line, "headers": req.get("headers", {}), "body": body or ""},
        "response": {"status": resp.get("status"), "headers": resp.get("headers", {})},
        "audit_data": {k: v for k, v in (entry.get("audit_data", {}) or {}).items() if k != "stopwatch"},
    }
    try:
        db.execute(
            "INSERT OR IGNORE INTO events(uid, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, "
            "rule_ids, score, ua, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                uid or None,
                parse_time(tr.get("time", "")),
                host,
                ip,
                geo_lookup(ip),
                method,
                uri[:2000],
                int(resp.get("status") or 0),
                act,
                cat,
                rid,
                rmsg[:300],
                rids,
                score,
                header(req.get("headers"), "user-agent")[:500],
                zlib.compress(json.dumps(detail, ensure_ascii=False).encode("utf-8"), 6),
            ),
        )
    except sqlite3.Error:
        return False
    return True


def _load_state():
    return read_json(STATE_FILE)


def _save_state(st):
    write_json_atomic(STATE_FILE, st)


def run(quiet: bool = False, block: bool = True) -> int:
    os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
    with open(LOCK_FILE, "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | (0 if block else fcntl.LOCK_NB))
        except OSError:
            return 0
        try:
            return _run(quiet)
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def iter_lines(f: BinaryIO, chunk_size: int = 1024 * 1024) -> Iterator[tuple]:
    """Yield (complete line, offset after it) from a binary file object; a trailing partial line is not yielded.

    Linear in the input: each chunk is scanned once and only the unfinished tail is carried over."""
    pos = f.tell()
    tail = b""
    while True:
        chunk = f.read(chunk_size)
        if not chunk:
            return
        buf = tail + chunk if tail else chunk
        start = 0
        while True:
            nl = buf.find(b"\n", start)
            if nl < 0:
                break
            pos += nl + 1 - start
            yield buf[start:nl], pos
            start = nl + 1
        tail = buf[start:]


def _open_audit_log(path):
    """Read-only file object for the audit log; refuses symlinks / anything but a regular file."""
    return os.fdopen(open_nofollow(path, os.O_RDONLY), "rb")


def _truncate_audit_log(path, read_stat):
    """Truncate the audit log in place, but only the very file that was read (same inode, regular, one link)."""
    fd = open_nofollow(path, os.O_WRONLY)
    try:
        now = os.fstat(fd)
        if (now.st_dev, now.st_ino) != (read_stat.st_dev, read_stat.st_ino):
            raise OSError(errno.ESTALE, "audit log was replaced", path)
        os.ftruncate(fd, 0)
    finally:
        os.close(fd)


def _run(quiet):
    audit_log = paths.AUDIT_LOG
    if not os.path.lexists(audit_log):
        return 0
    st = _load_state()
    cfg = load_config()
    try:
        f = _open_audit_log(audit_log)
    except OSError as e:
        LOG.error("not reading %s: %s", audit_log, e)
        return 0
    with f:
        s = os.fstat(f.fileno())
        offset = st.get("offset", 0)
        if st.get("inode") != s.st_ino or s.st_size < offset:
            offset = 0
        if s.st_size == offset:
            _maintenance(st, cfg)
            _save_state(st)
            return 0
        try:
            from . import geo

            geo_lookup = geo.lookup
        except ImportError:

            def geo_lookup(ip):
                return ""

        n = 0
        dec = json.JSONDecoder()
        f.seek(offset)
        with closing(open_db()) as db:
            for raw, end in iter_lines(f):
                offset = end
                line = raw.strip()
                if not line:
                    continue
                try:
                    entry, _ = dec.raw_decode(line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if store(db, entry, cfg, geo_lookup):
                    n += 1
                    if n % 500 == 0:
                        db.commit()
            db.commit()
        st.update({"inode": s.st_ino, "offset": offset, "last_run": int(time.time())})
        # rotate: once everything is read and the file is big, truncate it in place
        try:
            s2 = os.fstat(f.fileno())
            if s2.st_size >= ROTATE_BYTES and s2.st_size == offset:
                _truncate_audit_log(audit_log, s2)
                st["offset"] = 0
        except OSError as e:
            LOG.error("not rotating %s: %s", audit_log, e)
    _maintenance(st, cfg)
    _save_state(st)
    if not quiet:
        print(f"stored {n} events")
    return n


def relabel_all(cfg: dict | None = None) -> int:
    """Re-classify every stored event from its saved audit details (used after classification changes)."""
    cfg = cfg or load_config()
    with closing(open_db()) as db:
        n = 0
        rows = db.execute("SELECT id, detail, action FROM events").fetchall()
        for eid, blob, old in rows:
            try:
                entry = json.loads(zlib.decompress(blob).decode("utf-8", "replace"))
            except Exception:
                continue
            act = classify(entry, cfg)[0]
            if act != old:
                db.execute("UPDATE events SET action=? WHERE id=?", (act, eid))
                n += 1
        db.commit()
    return n


def _maintenance(st, cfg):
    if st.get("schema", 0) < 2:
        relabel_all(cfg)
    if st.get("schema", 0) < 3:
        with closing(open_db()) as db:
            if db.execute("PRAGMA auto_vacuum").fetchone()[0] == 0:
                db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                db.execute("VACUUM")  # one-off: converts an existing database so deletions free disk space
        st["schema"] = SCHEMA_VERSION
    now = int(time.time())
    if now - st.get("last_size_check", 0) >= 600:
        with closing(open_db()) as db:
            enforce_size(db, int(cfg.get("log_max_mb", 1024) or 1024) * 1024 * 1024)
        st["last_size_check"] = now
    if now - st.get("last_cleanup", 0) < 3600:
        return
    days = int(cfg.get("log_days", 30) or 30)
    with closing(open_db()) as db:
        db.execute("DELETE FROM events WHERE ts < ?", (now - days * 86400,))
        db.commit()
        db.execute("PRAGMA incremental_vacuum").fetchall()  # frees one page per result row: read them all
    st["last_cleanup"] = now
