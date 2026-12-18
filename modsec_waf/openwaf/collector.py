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
SCHEMA_VERSION = 4
BACKFILL_BATCH = 5000  # rows re-classified per collector run after the 1.7 upgrade (resumable)
SUMMARY_WINDOW = 3600  # summarised denials: one row per IP + rule + site per hour (opt-in, cfg["log_summarize"])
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
# ModSecurity's own message when a JSON / XML / multipart body cannot be parsed (msc_reqbody.c). It starts the message
# (client data can only follow it); such a request is refused with 500 before any phase-2 rule runs - also in Monitor.
BODY_PARSE_RE = re.compile(r"(JSON|XML|Multipart) pars(?:er|ing) error\b")
BODY_PARSE_CATEGORY = "Body parse error"
BODY_MONITOR_ID = "4100140"  # generator.main_conf: a body parse error in Monitor mode, passed on (logged)
# engine messages about the request body: they quote client data unescaped and never carry rule metadata
ENGINE_BODY_MSG_RE = re.compile(r"(?:(?:JSON|XML|Multipart) pars(?:er|ing) error|Request body)")
# "Rule 0x55d0c3a8 [id "942100"][file "/x.conf"][line "66"] - Execution error - PCRE limits exceeded (-8): ..."
PCRE_LIMIT_RE = re.compile(r'Rule [0-9a-fA-Fx]+ \[id "([0-9]{1,10})"\]\[file "([^"\\]*)"\]')
# a repeat hit of a rate rule names its counter: IP:rl<id>_c / _ban (up to 1.7), RESOURCE|SESSION|USER:rl<6 hex> (1.8)
RATE_REPEAT_RE = r"\b(?:IP:rl[a-z0-9]+_(?:c|ban)|(?:RESOURCE|SESSION|USER):rl[0-9a-f]{6})\b"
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
    ("modsec_waf/body-parse", "Body parse error"),
    ("modsec_waf/multipart", "Protocol violation"),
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

# Tags of the plugin's list rules (IP block list, country, direct IP, Tor / VPN / datacenter): stored as the event's
# "network" field. When such a rule only logged (Monitor) and OWASP rules found an attack in the same request, the
# event's category is the attack and the list is kept here (1.7).
NETWORK_TAGS = {
    "modsec_waf/ip-block": "IP block list",
    "modsec_waf/country": "Country block",
    "modsec_waf/direct-ip": "Direct IP access",
    "modsec_waf/anon-tor": "Tor",
    "modsec_waf/anon-vpn": "VPN",
    "modsec_waf/anon-datacenter": "Datacenter",
}
# denials that cfg["log_summarize"] stores as one row per IP + rule + site per hour (with a counter)
SUMMARY_NETWORKS = ("Country block", "Direct IP access", "Tor", "VPN", "Datacenter")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  uid TEXT UNIQUE,
  ts INTEGER,
  site TEXT, ip TEXT, country TEXT, method TEXT, uri TEXT, status INTEGER,
  action TEXT, category TEXT, rule_id TEXT, rule_msg TEXT, rule_ids TEXT,
  score INTEGER, ua TEXT, detail BLOB,
  network TEXT NOT NULL DEFAULT '', target TEXT NOT NULL DEFAULT '', rule_targets TEXT NOT NULL DEFAULT '',
  waf_us INTEGER, hits INTEGER NOT NULL DEFAULT 1, last_ts INTEGER, paths TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ev_ip ON events(ip, ts);
CREATE INDEX IF NOT EXISTS ev_site ON events(site, ts);
CREATE INDEX IF NOT EXISTS ev_action ON events(action, ts);
"""
# columns added in 1.7 (schema 4): added to existing databases by open_db() before anything queries them
NEW_COLUMNS = (
    ("network", "TEXT NOT NULL DEFAULT ''"),  # list rules that matched too, e.g. "VPN" or "Country block,Datacenter"
    ("target", "TEXT NOT NULL DEFAULT ''"),  # field the deciding OWASP rule matched, e.g. ARGS:comment (name only)
    ("rule_targets", "TEXT NOT NULL DEFAULT ''"),  # "941100=ARGS:comment,941160=ARGS:comment"
    ("waf_us", "INTEGER"),  # ModSecurity processing time (phases 1-5, microseconds) from the audit stopwatch
    ("hits", "INTEGER NOT NULL DEFAULT 1"),  # requests this row stands for (> 1 only for summarised denials)
    ("last_ts", "INTEGER"),  # time of the last request of a summarised row
    ("paths", "TEXT NOT NULL DEFAULT ''"),  # summarised row: JSON {path: requests}, up to SUMMARY_PATHS, "" = others
)
SUMMARY_PATHS = 5

MSG_FIELD_RE = re.compile(r'\[(\w+) "((?:[^"\\]|\\.)*)"\]')
# The field a rule matched, as stored per event and offered for a one-click exclusion. The name is chosen by whoever
# sent the request, so only plain names qualify: collection + ":" + letters, digits, _ - . [ ] (no "/", which
# ModSecurity would read as a regular expression, no quotes, commas, ";", ":" or spaces). Anything else is not stored.
TARGET_COLLECTIONS = (
    "ARGS",
    "ARGS_GET",
    "ARGS_POST",
    "ARGS_NAMES",
    "ARGS_GET_NAMES",
    "ARGS_POST_NAMES",
    "REQUEST_COOKIES",
    "REQUEST_COOKIES_NAMES",
    "REQUEST_HEADERS",
    "FILES",
    "FILES_NAMES",
)
SAFE_TARGET_RE = re.compile(r"^(?:" + "|".join(TARGET_COLLECTIONS) + r"):[A-Za-z0-9_.\-\[\]]{1,100}$")
_COLL = "(?:" + "|".join(sorted(TARGET_COLLECTIONS, key=len, reverse=True)) + ")"
# ModSecurity's own wording, at the end of the text before the first [file "..."]: 'Pattern match "..." at ARGS:x.',
# 'Matched phrase "..." at REQUEST_HEADERS:User-Agent.', 'Found 2 byte(s) in ARGS:x outside range: 1-255.'
AT_TARGET_RE = re.compile(r"(?: at | in )(" + _COLL + r":\S+?)(?:\.| outside range: [0-9, -]+\.)$")
ANY_AT_RE = re.compile(r"(?: at | in )" + _COLL + r":")  # findall: one entry per field named in the text
# libinjection rules (941100, 942100) only name the field in their logdata: "Matched Data: XSS data found within
# ARGS:x: <value>" - the first "found within" (what precedes it is a fixed label / fingerprint for these rules)
WITHIN_TARGET_RE = re.compile(r"found within (" + _COLL + r":[A-Za-z0-9_.\-\[\]]{1,100}): ")


def safe_target(t: str | None) -> str:
    """t if it is a plain field name that may go into a generated exclusion rule, else ''."""
    return t if t and SAFE_TARGET_RE.match(t) else ""


def message_target(m: str) -> str:
    """The field one audit-log rule message says it matched (e.g. ARGS:comment), or '' if unknown / not plain."""
    if not isinstance(m, str):
        return ""
    head, meta = split_message(m)
    head = head.rstrip()
    names = ANY_AT_RE.findall(head)
    if names:
        # ModSecurity named the field itself: that or nothing (logdata could be spoofed). A name that itself contains
        # " at ARGS:..." (two of them in the text) is ambiguous: nothing.
        if len(names) != 1:
            return ""
        t = AT_TARGET_RE.search(head)
        return safe_target(t.group(1)) if t else ""
    data = next((v for k, v in MSG_FIELD_RE.findall(meta) if k == "data"), "").replace('\\"', '"')
    i = data.find("found within ")
    t = WITHIN_TARGET_RE.match(data, i) if i >= 0 else None  # the first one only: later text is the matched value
    return safe_target(t.group(1)) if t else ""


def is_crs_rule(rid: str) -> bool:
    """An OWASP CRS detection rule (not the anomaly-score summaries)."""
    return rid.isdigit() and 911000 <= int(rid) < 980000 and rid not in SUMMARY_IDS


def waf_time(entry: dict) -> int | None:
    """ModSecurity processing time of the request in microseconds (phases 1-5 of the audit stopwatch), or None.

    This is the WAF's own work (what the OWASP rules cost), not the whole request: the JSON audit log has no total
    duration, and only logged events are in it."""
    sw = (entry.get("audit_data") or {}).get("stopwatch")
    if not isinstance(sw, dict):
        return None
    total, seen = 0, False
    for k in ("p1", "p2", "p3", "p4", "p5"):
        v = sw.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
            total += int(v)
            seen = True
    return total if seen else None


class Extras(NamedTuple):
    """Per-event fields stored next to the classification (1.7)."""

    network: str  # comma-separated NETWORK_TAGS names of the list rules that matched
    target: str  # field of the deciding OWASP rule (plain names only)
    rule_targets: str  # "<rule id>=<target>,..." for every OWASP rule with a plain target
    waf_us: int | None


def extras(entry: dict, top_id: str = "") -> Extras:
    msgs = [m for m in (entry.get("audit_data") or {}).get("messages") or [] if isinstance(m, str)]
    nets: list = []
    pairs: list = []
    for raw, m in zip(msgs, parse_messages(msgs)):
        for t in m["tags"]:
            n = NETWORK_TAGS.get(t)
            if n and n not in nets:
                nets.append(n)
        if is_crs_rule(m["id"]):
            t = message_target(raw)
            if t and (m["id"], t) not in pairs:
                pairs.append((m["id"], t))
    target = next((t for rid, t in pairs if rid == top_id), "") or (pairs[0][1] if pairs else "")
    return Extras(",".join(nets), target, ",".join(f"{r}={t}" for r, t in pairs)[:1000], waf_time(entry))


def open_db(path: str | None = None) -> sqlite3.Connection:
    path = path or paths.DB_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fresh = not os.path.exists(path)
    db = sqlite3.connect(path, timeout=30)
    if fresh:
        db.execute("PRAGMA auto_vacuum=INCREMENTAL")  # must be set before the first table exists
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    have = {r[1] for r in db.execute("PRAGMA table_info(events)")}
    missing = [(c, d) for c, d in NEW_COLUMNS if c not in have]
    if missing:  # a database from before 1.7: the panel may query it before the collector's migration has run
        for col, decl in missing:
            try:
                db.execute(f"ALTER TABLE events ADD COLUMN {col} {decl}")
            except sqlite3.OperationalError as e:  # added by another process meanwhile
                if "duplicate column" not in str(e):
                    raise
        db.commit()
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


def split_message(m: str) -> tuple:
    """(text, metadata) of one audit-log rule message.

    ModSecurity 2 writes the variable name (an argument / cookie / header name chosen by the client) unescaped into
    the text part ('Pattern match "..." at ARGS:<name>.'), so the text can contain anything that looks like metadata
    ('[id "4100123"] [tag "modsec_waf/direct-ip"]'). Its own metadata starts at the LAST ' [file "' and is escaped
    there (a quote in [data "..."] is written as \\x22 or \\"), so the metadata is read only from that point on.
    Messages without a [file] are the engine's own (body limits, body parse errors) and have no metadata. Engine
    messages about the request body quote request data without escaping it (e.g. a malformed multipart part header,
    which can contain ' [file "x"] [id "..."]'), so they never have metadata either, wherever a [file appears.
    ModSecurity's PCRE-limit message has its own format ('Rule 0x.. [id "942100"][file "..."]...'): only its id and
    file are read."""
    if ENGINE_BODY_MSG_RE.match(m):
        return m, ""
    pcre = PCRE_LIMIT_RE.match(m)
    if pcre:
        return m[pcre.end() :], f' [file "{pcre.group(2)}"] [id "{pcre.group(1)}"]'
    i = m.rfind(' [file "')
    if i <= 0:
        return m, ""
    return m[:i], m[i:]


def parse_messages(messages: list | None) -> list:
    out = []
    for m in messages or []:
        if not isinstance(m, str):
            continue
        prefix, meta = split_message(m)
        fields = {}
        tags = []
        for k, v in MSG_FIELD_RE.findall(meta):
            v = v.replace('\\"', '"')
            if k == "tag":
                tags.append(v)
            elif k not in fields:
                fields[k] = v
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
    """Candidate exclusion targets (e.g. ARGS:comment): the plain fields the matched rules name (message_target)."""
    found = []
    for m in (entry.get("audit_data", {}) or {}).get("messages", []) or []:
        t = message_target(m)
        if t and t not in found:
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
    # a body the engine could not finish parsing (cut off JSON, XML, multipart): refused by the engine itself (500)
    # before phase 2 - no rule id. A body found malformed while it was read reaches phase 2: the parse-error rule
    # answers 400 (Protection) or its Monitor twin logs it and it is passed on (an application 500 then is not ours).
    # Only the engine's own message (no [file]) counts, and only its start.
    parse_error = next((m for m in msgs if not m["file"] and BODY_PARSE_RE.match(m["match"])), None)
    reached_phase2 = any(m["id"] in ("200002", BODY_MONITOR_ID) for m in msgs)
    body_refused = status == 500 and parse_error is not None and not action.get("intercepted") and not reached_phase2
    intercepted = bool(action.get("intercepted")) or too_large or body_refused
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
        crs_attack = in_score >= thr_in or out_score >= thr_out
        if intercepted and blocker.startswith("41"):
            pool = [m for m in real if m["id"] == blocker] or real
        elif intercepted and blocker in ("949110", "959100"):
            pool = [m for m in real if not m["id"].startswith("41")] or real
        elif crs_attack:
            # a list rule that only logs (e.g. VPN in Monitor) plus an attack the OWASP rules scored over the threshold:
            # the event is the attack; the list goes to the "network" field (extras). Rate-limit rules keep their label.
            pool = [m for m in real if not any(t in NETWORK_TAGS for t in m["tags"])] or real

        def rank(m):
            return (SEVERITY_POINTS.get(m["severity"].upper(), 0), 1 if m["id"].startswith("41") else 0)

        top = max(pool, key=rank) if pool else (msgs[0] if msgs else {"id": "", "msg": "", "tags": []})
    if too_large:
        top = next(m for m in msgs if BODY_LIMIT_MSG in m["msg"])
        return Classification(act, "Request body too large", "", top["msg"], "", 0)
    real_ids = ",".join(dict.fromkeys(m["id"] for m in real))
    score = max(in_score, out_score)
    if body_refused and parse_error:
        kind = BODY_PARSE_RE.match(parse_error["match"]).group(1)  # type: ignore[union-attr]
        return Classification(
            act, BODY_PARSE_CATEGORY, "", f"{kind} request body could not be parsed (cut off or malformed)", real_ids, score
        )
    if intercepted and any(m["id"] == "200002" and m["match"].startswith("Access denied") for m in msgs):
        # the parse-error rule (protection mode, errors the engine does not refuse itself): 400; matches of other rules
        # (phase 1) are kept
        ids_400 = ",".join(dict.fromkeys(["200002", *(m["id"] for m in real)]))
        return Classification(act, BODY_PARSE_CATEGORY, "200002", "Request body could not be parsed", ids_400, score)
    cat = categorize([top] if top.get("tags") else []) if top.get("tags") else ""
    if not cat or cat == "Other":
        cat = categorize(pool or msgs)
    if cat == "Other" and re.search(RATE_REPEAT_RE, (action.get("message") or ""), re.I):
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


def summary_paths(raw: str, first_uri: str) -> dict:
    """{path: requests} of a summarised row ("" = requests to further paths); a fresh row stands for its own uri."""
    try:
        d = json.loads(raw) if raw else {}
    except ValueError:
        d = {}
    if not isinstance(d, dict) or not d:
        d = {(first_uri or "").split("?", 1)[0][:300]: 1}
    return d


def _summarise(db: sqlite3.Connection, cfg: dict, c: Classification, ts: int, site: str, ip: str, uri: str = "") -> bool:
    """cfg["log_summarize"]: add this denial to the row of the same IP + rule + site in the same hour, if there is one.

    Only plain list denials qualify (country, direct IP, Tor / VPN / datacenter blocked by the plugin, no OWASP rule
    involved). Returns True when the request was counted into an existing row (nothing else to store).
    Counting is not idempotent like INSERT OR IGNORE on the transaction id: if the audit log were read twice (the
    collector's state file lost), summarised rows would count those requests twice."""
    if not cfg.get("log_summarize") or c.action != "blocked" or not c.rule_id.startswith("41"):
        return False
    if c.category not in SUMMARY_NETWORKS or any(is_crs_rule(r) for r in c.rule_ids.split(",") if r):
        return False
    start = ts - ts % SUMMARY_WINDOW
    row = db.execute(
        "SELECT id, uri, paths FROM events WHERE ip=? AND ts>=? AND ts<? AND rule_id=? AND site=? AND action='blocked' "
        "ORDER BY id LIMIT 1",
        (ip, start, start + SUMMARY_WINDOW, c.rule_id, site),
    ).fetchone()
    if not row:
        return False
    # keep the first few distinct paths with their counts (search and "top URLs" still find them), the rest as ""
    paths = summary_paths(row[2], row[1])
    path = (uri or "").split("?", 1)[0][:300]
    if path not in paths and sum(1 for p in paths if p) >= SUMMARY_PATHS:
        path = ""
    paths[path] = paths.get(path, 0) + 1
    db.execute(
        "UPDATE events SET hits=hits+1, last_ts=MAX(COALESCE(last_ts, ts), ?), paths=? WHERE id=?",
        (ts, json.dumps(paths, ensure_ascii=False), row[0]),
    )
    return True


def store(db: sqlite3.Connection, entry: dict, cfg: dict, geo_lookup: Callable[[str], str]) -> bool:
    tr = entry.get("transaction", {}) or {}
    req = entry.get("request", {}) or {}
    resp = entry.get("response", {}) or {}
    uid = tr.get("transaction_id") or tr.get("id") or ""
    c = classify(entry, cfg)
    act, cat, rid, rmsg, rids, score = c
    if act == "logged" and not cfg.get("log_lowscore"):
        return False
    ts = parse_time(tr.get("time", ""))
    line = req.get("request_line", "") or ""
    parts = line.split(" ")
    method = parts[0] if parts else ""
    uri = parts[1] if len(parts) > 1 else ""
    host = header(req.get("headers"), "host").lower().split(":")[0] if header(req.get("headers"), "host") else ""
    ip = tr.get("remote_address", "")
    try:
        if _summarise(db, cfg, c, ts, host, ip, uri):
            return True
    except sqlite3.Error:
        return False
    x = extras(entry, rid)
    body = req.get("body")
    if isinstance(body, list):
        body = "\n".join(b if isinstance(b, str) else json.dumps(b) for b in body)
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
            "rule_ids, score, ua, detail, network, target, rule_targets, waf_us) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                uid or None,
                ts,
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
                x.network,
                x.target,
                x.rule_targets,
                x.waf_us,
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
    n = 0
    after = 0
    while True:
        changed, last = backfill(cfg, after, BACKFILL_BATCH, with_action=True)
        n += changed
        if last is None:
            return n
        after = last


def backfill(cfg: dict, after: int, limit: int, path: str | None = None, with_action: bool = False) -> tuple:
    """Re-classify up to `limit` events with id > after from their stored audit details: category, deciding rule
    (rule_id / rule_msg) and the 1.7 fields network / target / rule_targets (WAF time cannot be recovered: the
    stopwatch was never stored). The action is
    left alone unless with_action: it depends on the site's mode and threshold at the time of the request, and those
    may have changed since. The category ("attack first" needs the OWASP score over the threshold) uses today's
    thresholds - an approximation for events from before a threshold change.
    Returns (rows changed, last id done, or None when there is nothing left after this batch)."""
    with closing(open_db(path)) as db:
        rows = db.execute(
            "SELECT id, detail, action, category, network, target, rule_targets, rule_id, rule_msg FROM events "
            "WHERE id>? ORDER BY id LIMIT ?",
            (after, limit),
        ).fetchall()
        if not rows:
            return 0, None
        n = 0
        for eid, blob, *old in rows:
            try:
                entry = json.loads(zlib.decompress(blob).decode("utf-8", "replace"))
            except Exception:
                continue
            c = classify(entry, cfg)
            x = extras(entry, c.rule_id)
            new = [
                c.action if with_action else old[0],
                c.category,
                x.network,
                x.target,
                x.rule_targets,
                c.rule_id,
                c.rule_msg[:300],
            ]
            if c.category == "Request body too large":
                new[1], new[5], new[6] = old[1], old[5], old[6]  # nothing to re-derive
            if new != list(old):
                db.execute(
                    "UPDATE events SET action=?, category=?, network=?, target=?, rule_targets=?, rule_id=?, rule_msg=? "
                    "WHERE id=?",
                    (*new, eid),
                )
                n += 1
        db.commit()
        return n, (rows[-1][0] if len(rows) == limit else None)  # a short batch was the last one


def _maintenance(st, cfg):
    if st.get("schema", 0) < 2:
        relabel_all(cfg)
        st["backfill_done"] = True  # relabel_all already wrote the 1.7 fields
    if st.get("schema", 0) < 3:
        with closing(open_db()) as db:
            if db.execute("PRAGMA auto_vacuum").fetchone()[0] == 0:
                db.execute("PRAGMA auto_vacuum=INCREMENTAL")
                db.execute("VACUUM")  # one-off: converts an existing database so deletions free disk space
    if st.get("schema", 0) < 4 and not st.get("backfill_done"):
        # 1.7: list rules + attack -> the attack is the category, the list the network field; matched fields. In
        # batches (the database can hold up to log_max_mb), resumed by the next run.
        changed, last = backfill(cfg, int(st.get("backfill_after") or 0), BACKFILL_BATCH)
        st["backfill_changed"] = int(st.get("backfill_changed") or 0) + changed
        if last is None:
            st["backfill_done"] = True
            st.pop("backfill_after", None)
        else:
            st["backfill_after"] = last
    if st.get("backfill_done") or st.get("schema", 0) >= 4:
        st["schema"] = SCHEMA_VERSION
        st.pop("backfill_done", None)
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
