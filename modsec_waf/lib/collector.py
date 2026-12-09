#!/www/server/panel/pyenv/bin/python3
# coding: utf-8
"""ModSecurity WAF (aaPanel plugin) - audit log collector.

Reads the ModSecurity JSON audit log incrementally and stores one row per
transaction in SQLite. Run every minute from cron and on demand by the panel.
"""
import os, sys, json, time, re, sqlite3, zlib, fcntl
from datetime import datetime

DATA_DIR = "/www/server/modsec_waf"
AUDIT_LOG = DATA_DIR + "/logs/audit.log"
DB_FILE = DATA_DIR + "/db/waf.db"
STATE_FILE = DATA_DIR + "/state/collector.json"
LOCK_FILE = DATA_DIR + "/state/collector.lock"
CONFIG_FILE = DATA_DIR + "/config.json"
MODES_FILE = DATA_DIR + "/state/site_modes.json"
ROTATE_BYTES = 20 * 1024 * 1024
MAX_BODY = 64 * 1024
SEVERITY_POINTS = {"CRITICAL": 5, "ERROR": 4, "WARNING": 3, "NOTICE": 2}
SEVERITY_NUM = {"0": "EMERGENCY", "1": "ALERT", "2": "CRITICAL", "3": "ERROR", "4": "WARNING", "5": "NOTICE", "6": "INFO", "7": "DEBUG"}
SUMMARY_IDS = {"949110", "959100", "980170", "980099", "949111", "959101", "200002"}

CATEGORY_TAGS = [
    ("modsec_waf/ip-block", "IP block list"),
    ("modsec_waf/country", "Country block"),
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
TARGET_RE = re.compile(r"\b((?:ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS|"
                       r"REQUEST_HEADERS_NAMES|FILES|FILES_NAMES|XML|REQUEST_BODY|REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING)"
                       r"(?::[A-Za-z0-9_\-\.\[\]/@]+)?)")


def open_db():
    os.makedirs(os.path.dirname(DB_FILE), exist_ok=True)
    db = sqlite3.connect(DB_FILE, timeout=30)
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    return db


def load_config():
    try:
        cfg = json.load(open(CONFIG_FILE))
    except Exception:
        cfg = {}
    try:
        cfg["_modes"] = json.load(open(MODES_FILE))
    except Exception:
        cfg["_modes"] = {"global": cfg.get("mode", "detect"), "hosts": {}}
    return cfg


def site_mode(cfg, host):
    """Effective CRS mode (block|detect) for a host, from the map the plugin writes on every apply."""
    m = cfg.get("_modes") or {}
    return (m.get("hosts") or {}).get((host or "").lower(), m.get("global") or cfg.get("mode", "detect"))


def parse_messages(messages):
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
        out.append({"id": fields.get("id", ""), "msg": fields.get("msg", prefix[:200]), "data": fields.get("data", ""),
                    "severity": sev, "tags": tags, "file": os.path.basename(fields.get("file", "")),
                    "match": prefix[:500], "pl": next((t.split("/")[-1] for t in tags if t.startswith("paranoia-level/")), "")})
    return out


def suggest_targets(entry):
    """Candidate exclusion targets (e.g. ARGS:comment) found in the matched rule messages."""
    found = []
    for m in (entry.get("audit_data", {}) or {}).get("messages", []) or []:
        if not isinstance(m, str):
            continue
        for t in TARGET_RE.findall(m):
            if t not in found and not t.startswith("TX"):
                found.append(t)
    return found[:10]


def categorize(msgs):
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


# action values stored in the DB:
#   blocked   - stopped by ModSecurity
#   monitored - matched/over the threshold but LET THROUGH (site in monitor mode, or the WAF did not act)
#   server    - over the threshold, not intercepted by the WAF, but the web server itself rejected it (e.g. aaPanel's
#               "deny .env/.git" <Files> rule answers 403 before ModSecurity's blocking phase runs)
#   counted   - rate-limit rule in Count mode (log only, by design)
#   logged    - matched rules below the threshold (stored only when "low-score events" is on)
def classify(entry, cfg):
    ad = entry.get("audit_data", {}) or {}
    msgs = parse_messages(ad.get("messages", []))
    action = ad.get("action", {}) or {}
    intercepted = bool(action.get("intercepted"))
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
    thr_in = int(cfg.get("inbound_threshold", 5) or 5)
    thr_out = int(cfg.get("outbound_threshold", 4) or 4)
    rate_hit = any("modsec_waf/ratelimit" in m["tags"] for m in real)
    status = int((entry.get("response") or {}).get("status") or 0)
    host = header((entry.get("request") or {}).get("headers"), "host").lower().split(":")[0]
    if intercepted:
        act = "blocked"
    elif rate_hit:
        act = "counted"
    elif in_score >= thr_in or out_score >= thr_out or plugin_hit:
        if site_mode(cfg, host) != "detect" and 400 <= status < 500 and status != 404:
            act = "server"
        else:
            act = "monitored"
    else:
        act = "logged"
    if intercepted and not real:
        top = {"id": "", "msg": (action.get("message") or "")[:200], "tags": []}
        for m in msgs:
            if m["id"] in ("949110", "959100"):
                top = m
    else:
        def rank(m):
            return (SEVERITY_POINTS.get(m["severity"].upper(), 0), 1 if m["id"].startswith("41") else 0)
        top = max(real, key=rank) if real else (msgs[0] if msgs else {"id": "", "msg": "", "tags": []})
    cat = categorize([top] if top.get("tags") else []) if top.get("tags") else ""
    if not cat or cat == "Other":
        cat = categorize(real or msgs)
    if cat == "Other" and re.search(r"\bIP:rl[a-z0-9]+_(?:c|ban)\b", (action.get("message") or ""), re.I):
        cat = "Rate limit"   # repeat hit of a rate rule (no rule message by design)
    ids = []
    for m in real:
        if m["id"] not in ids:
            ids.append(m["id"])
    return act, cat, top.get("id", ""), top.get("msg", ""), ",".join(ids), max(in_score, out_score)


def header(headers, name):
    for k, v in (headers or {}).items():
        if k.lower() == name:
            return v if isinstance(v, str) else str(v)
    return ""


def parse_time(s):
    try:
        return int(datetime.strptime(s, "%d/%b/%Y:%H:%M:%S.%f %z").timestamp())
    except Exception:
        try:
            return int(datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").timestamp())
        except Exception:
            return int(time.time())


def store(db, entry, cfg, geo_lookup):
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
    detail = {"transaction": tr, "request": {"request_line": line, "headers": req.get("headers", {}), "body": body or ""},
              "response": {"status": resp.get("status"), "headers": resp.get("headers", {})},
              "audit_data": {k: v for k, v in (entry.get("audit_data", {}) or {}).items() if k != "stopwatch"}}
    try:
        db.execute("INSERT OR IGNORE INTO events(uid, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, "
                   "rule_ids, score, ua, detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (uid or None, parse_time(tr.get("time", "")), host, ip, geo_lookup(ip), method, uri[:2000],
                    int(resp.get("status") or 0), act, cat, rid, rmsg[:300], rids, score,
                    header(req.get("headers"), "user-agent")[:500],
                    zlib.compress(json.dumps(detail, ensure_ascii=False).encode("utf-8"), 6)))
    except sqlite3.Error:
        return False
    return True


def _load_state():
    try:
        return json.load(open(STATE_FILE))
    except Exception:
        return {}


def _save_state(st):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(st, f)
    os.rename(tmp, STATE_FILE)


def run(quiet=False, block=True):
    os.makedirs(os.path.dirname(LOCK_FILE), exist_ok=True)
    lock = open(LOCK_FILE, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | (0 if block else fcntl.LOCK_NB))
    except OSError:
        return 0
    try:
        return _run(quiet)
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        lock.close()


def _run(quiet):
    if not os.path.exists(AUDIT_LOG):
        return 0
    st = _load_state()
    cfg = load_config()
    s = os.stat(AUDIT_LOG)
    offset = st.get("offset", 0)
    if st.get("inode") != s.st_ino or s.st_size < offset:
        offset = 0
    if s.st_size == offset:
        _maintenance(st, cfg)
        _save_state(st)
        return 0
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    try:
        import geo
        geo_lookup = geo.lookup
    except Exception:
        geo_lookup = lambda ip: ""
    db = open_db()
    n = 0
    dec = json.JSONDecoder()
    with open(AUDIT_LOG, "rb") as f:
        f.seek(offset)
        buf = b""
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            buf += chunk
            while True:
                nl = buf.find(b"\n")
                if nl < 0:
                    break
                line = buf[:nl].strip()
                buf = buf[nl + 1:]
                offset_line = len(line)
                if not line:
                    continue
                try:
                    entry, _ = dec.raw_decode(line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                if store(db, entry, cfg, geo_lookup):
                    n += 1
                if n and n % 500 == 0:
                    db.commit()
        offset = f.tell() - len(buf)
    db.commit()
    db.close()
    st.update({"inode": s.st_ino, "offset": offset, "last_run": int(time.time())})
    # rotate: once everything is read and the file is big, truncate it in place
    try:
        s2 = os.stat(AUDIT_LOG)
        if s2.st_size >= ROTATE_BYTES and s2.st_size == offset:
            os.truncate(AUDIT_LOG, 0)
            st["offset"] = 0
    except OSError:
        pass
    _maintenance(st, cfg)
    _save_state(st)
    if not quiet:
        print("stored {} events".format(n))
    return n


def relabel_all(cfg=None):
    """Re-classify every stored event from its saved audit details (used after classification changes)."""
    cfg = cfg or load_config()
    db = open_db()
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
    db.close()
    return n


def _maintenance(st, cfg):
    if st.get("schema") != 2:
        relabel_all(cfg)
        st["schema"] = 2
    now = int(time.time())
    if now - st.get("last_cleanup", 0) < 3600:
        return
    days = int(cfg.get("log_days", 30) or 30)
    db = open_db()
    db.execute("DELETE FROM events WHERE ts < ?", (now - days * 86400,))
    db.commit()
    db.close()
    st["last_cleanup"] = now


if __name__ == "__main__":
    run(quiet=False, block=False)
