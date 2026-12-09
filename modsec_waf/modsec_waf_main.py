#!/usr/bin/python
# coding: utf-8
# +-------------------------------------------------------------------
# | ModSecurity WAF for aaPanel (Apache)
# | ModSecurity 2 + OWASP Core Rule Set, managed from the panel.
# +-------------------------------------------------------------------
# Notes for maintainers:
#  * Never define a `_check` method in this class: it would make every method
#    reachable WITHOUT a panel login (aaPanel dynamic routing).
#  * POST parameter names `action`, `s`, `name`, `a` are reserved by the panel.
#  * Everything Apache's `www` user must read/write lives under DATA_DIR,
#    because the panel chmods the plugin directory to 600 on import.
import sys, os, json, re, time, ipaddress, shutil, sqlite3, zlib, io, csv

os.chdir("/www/server/panel")
sys.path.insert(0, "class/")
import public

PLUGIN_DIR = "/www/server/panel/plugin/modsec_waf"
DATA_DIR = "/www/server/modsec_waf"
CONF_DIR = DATA_DIR + "/conf"
STATE_DIR = DATA_DIR + "/state"
LOG_DIR = DATA_DIR + "/logs"
DB_FILE = DATA_DIR + "/db/waf.db"
GEO_DIR = DATA_DIR + "/geo"
CONFIG_FILE = DATA_DIR + "/config.json"
APACHE = "/www/server/apache"
MODULE_SO = APACHE + "/modules/mod_security2.so"
INCLUDE_FILE = "/www/server/panel/vhost/apache/0.modsec_waf.conf"
CRS_DIR = DATA_DIR + "/crs/current"
PY = "/www/server/panel/pyenv/bin/python3"
VERSION = "1.1.0"

# CRS rule files by category (CRS 4.x file names)
CATEGORIES = [
    ("scanner", "Scanner detection", "Known vulnerability scanners and bots by User-Agent", ["REQUEST-913-SCANNER-DETECTION.conf"]),
    ("protocol", "Protocol enforcement", "Malformed / non-standard HTTP requests", ["REQUEST-920-PROTOCOL-ENFORCEMENT.conf"]),
    ("protocol_attack", "Protocol attacks", "HTTP request smuggling, response splitting, header injection", ["REQUEST-921-PROTOCOL-ATTACK.conf", "REQUEST-922-MULTIPART-ATTACK.conf"]),
    ("lfi", "Local file inclusion", "Path traversal and access to OS files", ["REQUEST-930-APPLICATION-ATTACK-LFI.conf"]),
    ("rfi", "Remote file inclusion", "Including files from remote URLs", ["REQUEST-931-APPLICATION-ATTACK-RFI.conf"]),
    ("rce", "Remote code execution", "Unix/Windows shell command injection", ["REQUEST-932-APPLICATION-ATTACK-RCE.conf"]),
    ("php", "PHP injection", "PHP code, functions and wrappers in requests", ["REQUEST-933-APPLICATION-ATTACK-PHP.conf"]),
    ("generic", "Generic attacks", "Node.js, Ruby, Perl, SSRF and other generic injections", ["REQUEST-934-APPLICATION-ATTACK-GENERIC.conf"]),
    ("xss", "Cross-site scripting (XSS)", "Script injection in parameters, headers and cookies", ["REQUEST-941-APPLICATION-ATTACK-XSS.conf"]),
    ("sqli", "SQL injection", "SQL injection patterns, libinjection", ["REQUEST-942-APPLICATION-ATTACK-SQLI.conf"]),
    ("session", "Session fixation", "Session ID fixation attempts", ["REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf"]),
    ("java", "Java attacks", "Java deserialization, Log4Shell, Spring", ["REQUEST-944-APPLICATION-ATTACK-JAVA.conf"]),
    ("leakage", "Data leakage (responses)", "Error messages, source code and directory listings in responses (needs response inspection)",
     ["RESPONSE-950-DATA-LEAKAGES.conf", "RESPONSE-951-DATA-LEAKAGES-SQL.conf", "RESPONSE-952-DATA-LEAKAGES-JAVA.conf",
      "RESPONSE-953-DATA-LEAKAGES-PHP.conf", "RESPONSE-954-DATA-LEAKAGES-IIS.conf", "RESPONSE-955-WEB-SHELLS.conf",
      "RESPONSE-956-DATA-LEAKAGES-RUBY.conf"]),
]
ALWAYS_FILES_PRE = ["REQUEST-901-INITIALIZATION.conf", "REQUEST-905-COMMON-EXCEPTIONS.conf", "REQUEST-911-METHOD-ENFORCEMENT.conf"]
ALWAYS_FILES_MID = ["REQUEST-949-BLOCKING-EVALUATION.conf", "REQUEST-999-COMMON-EXCEPTIONS-AFTER.conf"]
ALWAYS_FILES_POST = ["RESPONSE-959-BLOCKING-EVALUATION.conf", "RESPONSE-980-CORRELATION.conf"]

DEFAULT_CONFIG = {
    "enabled": False,
    "mode": "detect",            # detect (log only) | block
    "paranoia": 1,
    "inbound_threshold": 5,
    "outbound_threshold": 4,
    "body_limit_mb": 12,
    "response_inspection": False,
    "deny_status": 403,
    "categories": dict((c[0], c[0] != "leakage") for c in CATEGORIES),
    "ip_allow": [],
    "ip_block": [],
    "country": {"mode": "off", "list": [], "exempt_paths": ["/.well-known/"]},
    "url_allow": [],
    "rate_rules": [{"id": "default", "name": "All traffic", "enabled": False, "site": "", "path": "", "match": "",
                    "methods": [], "count_static": False, "limit": 600, "window": 60, "action": "block",
                    "penalty": 0, "status": 429}],
    "exclusions": [],
    "sites": {},
    "log_days": 30,
    "log_lowscore": False,
}

TARGET_RE = re.compile(r"^(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|"
                       r"REQUEST_HEADERS|REQUEST_HEADERS_NAMES|REQUEST_BODY|XML|FILES|FILES_NAMES|REQUEST_URI|REQUEST_FILENAME|"
                       r"REQUEST_BASENAME|QUERY_STRING|REQUEST_LINE|TX)(:[A-Za-z0-9_\-\.\[\]/@]{1,128})?$")
RULES_RE = re.compile(r"^(\d{1,9}(-\d{1,9})?)$")
TAG_RE = re.compile(r"^tag:[A-Za-z0-9_\-/\.]{1,100}$")
PATH_SAFE_RE = re.compile(r"^/[A-Za-z0-9_\-\./~%+=:@!,;()*]{0,500}$")
RATE_WINDOWS = (10, 30, 60, 120, 300, 600)
RATE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
RATE_NAME_RE = re.compile(r"^[A-Za-z0-9 _\-\.()/]{1,60}$")
STATIC_RX = "\\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3)$"
DOMAIN_RE = re.compile(r"^[a-z0-9*]([a-z0-9\-\.*]{0,250})$")


def _ok(msg="Success", **extra):
    r = {"status": True, "msg": msg}
    r.update(extra)
    return r


def _err(msg):
    return {"status": False, "msg": msg}


def _arg(args, key, default=None):
    try:
        if key in args:
            v = getattr(args, key)
            return v if v is not None else default
    except Exception:
        pass
    return default


def _int(v, default, lo=None, hi=None):
    try:
        v = int(str(v).strip())
    except Exception:
        return default
    if lo is not None and v < lo: v = lo
    if hi is not None and v > hi: v = hi
    return v


def _bool(v):
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def _shell(cmd):
    out = public.ExecShell(cmd)
    return (out[0] or "") + (out[1] or "")


def _norm_ip(raw):
    """Validate an IP / CIDR and return the normalised string accepted by @ipMatchFromFile."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            if net.prefixlen == net.max_prefixlen:   # x.x.x.x/32 makes Apache refuse to start
                return str(net.network_address)
            return str(net)
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _esc(s):
    """Escape a value for use inside a double-quoted ModSecurity operator/action argument."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def _rx_escape(s):
    return re.sub(r"([.^$*+?(){}\[\]|\\/])", r"\\\1", s)


class modsec_waf_main:

    def __init__(self):
        for d in (DATA_DIR, CONF_DIR, STATE_DIR, LOG_DIR, DATA_DIR + "/db", GEO_DIR):
            if not os.path.exists(d):
                os.makedirs(d, 0o755)

    # ------------------------------------------------------------------ config
    def _load(self):
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
        user = {}
        if os.path.exists(CONFIG_FILE):
            try:
                user = json.loads(public.ReadFile(CONFIG_FILE)) or {}
            except Exception:
                user = {}
        for k, v in user.items():
            if isinstance(v, dict) and isinstance(cfg.get(k), dict) and k not in ("sites",):
                cfg[k].update(v)
            else:
                cfg[k] = v
        if self._migrate(cfg, user) and os.path.exists(CONFIG_FILE):
            self._save(cfg)   # persist the v1.0 -> v1.1 migration once
        return cfg

    def _migrate(self, cfg, user):
        """v1.0 'cc' block + per-site cc_limit -> v1.1 rate_rules (same limits, ban kept as penalty)."""
        changed = "cc" in cfg or any("cc_limit" in sc for sc in (cfg.get("sites") or {}).values())
        old = cfg.pop("cc", None)
        if old is not None and "rate_rules" not in user:
            rules = [{"id": "default", "name": "All traffic", "enabled": bool(old.get("enabled")), "site": "", "path": "",
                      "match": "", "methods": [], "count_static": not old.get("skip_static", True),
                      "limit": max(10, int(old.get("limit", 600))), "window": self._snap_window(old.get("window", 60)),
                      "action": "block", "penalty": int(old.get("ban", 0) or 0), "status": int(old.get("status", 429))}]
            for name, sc in sorted((cfg.get("sites") or {}).items()):
                if int(sc.get("cc_limit") or 0) > 0:
                    rules.append(dict(rules[0], id="site" + public.md5(name)[:6], name=("Site " + name)[:60], site=name,
                                      limit=max(10, int(sc["cc_limit"]))))
            cfg["rate_rules"] = rules
        for sc in (cfg.get("sites") or {}).values():
            sc.pop("cc_limit", None)
        return changed

    @staticmethod
    def _snap_window(w):
        try:
            w = int(w)
        except Exception:
            return 60
        return min(RATE_WINDOWS, key=lambda x: abs(x - w))

    def _save(self, cfg):
        tmp = CONFIG_FILE + ".tmp"
        public.WriteFile(tmp, json.dumps(cfg, indent=1, ensure_ascii=False))
        os.rename(tmp, CONFIG_FILE)
        os.chmod(CONFIG_FILE, 0o600)

    # ------------------------------------------------------------------ status
    def _module_ok(self):
        return os.path.exists(MODULE_SO)

    def _crs_ok(self):
        return os.path.isdir(CRS_DIR + "/rules")

    def _read_state(self, name):
        f = STATE_DIR + "/" + name
        return (public.ReadFile(f) or "").strip() if os.path.exists(f) else ""

    def _build_running(self):
        return bool(_shell("pgrep -f '[m]odsec_waf/lib/build_modsec.sh' || true").strip())

    def _apache_installed(self):
        return os.path.exists(APACHE + "/bin/httpd")

    def get_status(self, args):
        cfg = self._load()
        build = {}
        if os.path.exists(STATE_DIR + "/build.json"):
            try:
                build = json.loads(public.ReadFile(STATE_DIR + "/build.json"))
            except Exception:
                build = {}
        loaded = False
        if self._apache_installed():
            loaded = "security2_module" in _shell(APACHE + "/bin/httpd -M 2>/dev/null | grep -i security2")
        webserver = public.GetWebServer() if hasattr(public, "GetWebServer") else "apache"
        return {
            "version": VERSION,
            "webserver": webserver,
            "apache_installed": self._apache_installed(),
            "module_installed": self._module_ok(),
            "module_loaded": loaded,
            "modsec_version": self._read_state("modsec_version"),
            "crs_installed": self._crs_ok(),
            "crs_version": self._read_state("crs_version"),
            "geo_version": self._read_state("geo_version"),
            "building": self._build_running(),
            "build": build,
            "enabled": bool(cfg.get("enabled")) and os.path.exists(INCLUDE_FILE),
            "mode": cfg.get("mode"),
            "paranoia": cfg.get("paranoia"),
            "include_present": os.path.exists(INCLUDE_FILE),
        }

    def install_engine(self, args):
        """Build mod_security2.so + download CRS in the background."""
        if not self._apache_installed():
            return _err("Apache is not installed. Install Apache 2.4 from the App Store first (this version supports Apache only).")
        if self._build_running():
            return _err("A build is already running")
        what = _arg(args, "what", "all")
        if what not in ("all", "module", "crs"):
            what = "all"
        os.makedirs(LOG_DIR, exist_ok=True)
        public.ExecShell("nohup bash {}/lib/build_modsec.sh {} > {}/build.log 2>&1 &".format(PLUGIN_DIR, what, LOG_DIR))
        public.WriteLog("ModSecurity WAF", "Started engine build/update ({})".format(what))
        return _ok("Started. This takes a few minutes; progress is shown below.")

    def get_build_log(self, args):
        f = LOG_DIR + "/build.log"
        body = public.GetNumLines(f, 200) if os.path.exists(f) else ""
        return {"running": self._build_running(), "log": body, "status": self.get_status(None)}

    # ------------------------------------------------------------------ sites
    def _panel_sites(self):
        sites = public.M("sites").field("id,name,path,status,project_type").order("id asc").select()
        if not isinstance(sites, list):
            return []
        out = []
        for s in sites:
            if s.get("project_type") and str(s.get("project_type")).upper() not in ("PHP", ""):
                pass
            doms = public.M("domain").where("pid=?", (s["id"],)).field("name").select()
            names = [d["name"].lower() for d in doms if isinstance(d, dict)] if isinstance(doms, list) else []
            if s["name"].lower() not in names:
                names.insert(0, s["name"].lower())
            out.append({"id": s["id"], "name": s["name"], "domains": names, "status": s.get("status")})
        return out

    def get_sites(self, args):
        cfg = self._load()
        sites = self._panel_sites()
        counts = {}
        try:
            db = self._db()
            since = int(time.time()) - 86400
            for row in db.execute("SELECT site, action, COUNT(*) FROM events WHERE ts>=? GROUP BY site, action", (since,)):
                counts.setdefault(row[0], {})[row[1]] = row[2]
            db.close()
        except Exception:
            pass
        for s in sites:
            sc = cfg["sites"].get(s["name"], {})
            s["mode"] = sc.get("mode", "inherit")
            s["paranoia"] = sc.get("paranoia", 0)
            c = {}
            for d in s["domains"]:
                for k, v in counts.get(d, {}).items():
                    c[k] = c.get(k, 0) + v
            s["blocked_24h"] = c.get("blocked", 0) + c.get("server", 0)
            s["monitored_24h"] = c.get("monitored", 0)
        return {"sites": sites, "global_mode": cfg["mode"], "global_paranoia": cfg["paranoia"], "enabled": cfg["enabled"]}

    def set_site(self, args):
        site = _arg(args, "site_name", "")
        valid = dict((s["name"], s) for s in self._panel_sites())
        if site not in valid:
            return _err("Unknown site")
        mode = _arg(args, "mode", "inherit")
        if mode not in ("inherit", "block", "detect", "off"):
            return _err("Invalid mode")
        cfg = self._load()
        cfg["sites"][site] = {
            "mode": mode,
            "paranoia": _int(_arg(args, "paranoia", 0), 0, 0, 4),
        }
        return self._save_apply(cfg, "Site {} set to {}".format(site, mode))

    # ------------------------------------------------------------------ global settings
    def get_config(self, args):
        cfg = self._load()
        cfg["category_info"] = [{"key": c[0], "title": c[1], "desc": c[2]} for c in CATEGORIES]
        cfg["custom_rules"] = public.ReadFile(CONF_DIR + "/custom.conf") or "" if os.path.exists(CONF_DIR + "/custom.conf") else ""
        return cfg

    def set_global(self, args):
        cfg = self._load()
        mode = _arg(args, "mode", cfg["mode"])
        if mode not in ("detect", "block"):
            return _err("Invalid mode")
        cfg["mode"] = mode
        cfg["paranoia"] = _int(_arg(args, "paranoia", cfg["paranoia"]), 1, 1, 4)
        cfg["inbound_threshold"] = _int(_arg(args, "inbound_threshold", cfg["inbound_threshold"]), 5, 1, 1000)
        cfg["outbound_threshold"] = _int(_arg(args, "outbound_threshold", cfg["outbound_threshold"]), 4, 1, 1000)
        cfg["body_limit_mb"] = _int(_arg(args, "body_limit_mb", cfg["body_limit_mb"]), 12, 1, 1024)
        cfg["deny_status"] = _int(_arg(args, "deny_status", cfg["deny_status"]), 403, 400, 599)
        if "response_inspection" in args:
            cfg["response_inspection"] = _bool(_arg(args, "response_inspection"))
        if "log_days" in args:
            cfg["log_days"] = _int(_arg(args, "log_days"), 30, 1, 365)
        if "log_lowscore" in args:
            cfg["log_lowscore"] = _bool(_arg(args, "log_lowscore"))
        if "categories" in args:
            try:
                cats = json.loads(_arg(args, "categories"))
                for c in CATEGORIES:
                    if c[0] in cats:
                        cfg["categories"][c[0]] = bool(cats[c[0]])
            except Exception:
                return _err("Invalid categories")
        return self._save_apply(cfg, "Global settings saved")

    def set_enabled(self, args):
        cfg = self._load()
        want = _bool(_arg(args, "enabled", "0"))
        if want and not (self._module_ok() and self._crs_ok()):
            return _err("The engine is not installed yet. Run the installation first.")
        cfg["enabled"] = want
        return self._save_apply(cfg, "WAF {}".format("enabled" if want else "disabled"))

    # ------------------------------------------------------------------ IP lists
    def get_ip_list(self, args):
        cfg = self._load()
        return {"allow": cfg["ip_allow"], "block": cfg["ip_block"]}

    def add_ip(self, args):
        lst = _arg(args, "list_type", "block")
        if lst not in ("allow", "block"):
            return _err("Invalid list")
        note = (_arg(args, "note", "") or "")[:200]
        raw = re.split(r"[\s,;]+", _arg(args, "ips", "") or "")
        good, bad = [], []
        for r in raw:
            if not r:
                continue
            n = _norm_ip(r)
            (good if n else bad).append(n or r)
        if not good:
            return _err("No valid IP addresses or CIDR ranges")
        cfg = self._load()
        key = "ip_" + lst
        other = "ip_" + ("block" if lst == "allow" else "allow")
        existing = set(x["ip"] for x in cfg[key])
        now = int(time.time())
        added = 0
        for ip in good:
            cfg[other] = [x for x in cfg[other] if x["ip"] != ip]
            if ip not in existing:
                cfg[key].append({"ip": ip, "note": note, "time": now})
                existing.add(ip)
                added += 1
        r = self._save_apply(cfg, "{} IP(s) added to the {} list".format(added, lst))
        if bad and r.get("status"):
            r["msg"] += " (ignored invalid: {})".format(", ".join(bad[:10]))
        return r

    def del_ip(self, args):
        lst = _arg(args, "list_type", "block")
        if lst not in ("allow", "block"):
            return _err("Invalid list")
        ips = set(re.split(r"[\s,]+", _arg(args, "ips", "") or ""))
        cfg = self._load()
        key = "ip_" + lst
        before = len(cfg[key])
        cfg[key] = [x for x in cfg[key] if x["ip"] not in ips]
        return self._save_apply(cfg, "{} removed".format(before - len(cfg[key])))

    # ------------------------------------------------------------------ country
    def get_country(self, args):
        cfg = self._load()
        codes = []
        f = "/www/server/panel/BTPanel/static/js/countryCode.json"
        try:
            for c in json.loads(public.ReadFile(f)):
                if c.get("ab"):
                    codes.append({"code": c["ab"].upper(), "name": c.get("country_name_en", c["ab"])})
        except Exception:
            pass
        have = set(x["code"] for x in codes)
        geo_counts = {}
        if os.path.isdir(GEO_DIR + "/cc"):
            for fn in os.listdir(GEO_DIR + "/cc"):
                cc = fn.split(".")[0].upper()
                geo_counts[cc] = 1
                if cc not in have and re.match(r"^[A-Z]{2}$", cc):
                    codes.append({"code": cc, "name": cc})
        codes.sort(key=lambda x: x["name"])
        return {"config": cfg["country"], "countries": codes, "geo_version": self._read_state("geo_version"),
                "geo_ready": bool(geo_counts), "geo_running": bool(_shell("pgrep -f '[m]odsec_waf/lib/geo.py' || true").strip())}

    def set_country(self, args):
        cfg = self._load()
        mode = _arg(args, "mode", "off")
        if mode not in ("off", "block", "allow"):
            return _err("Invalid mode")
        codes = [c.strip().upper() for c in re.split(r"[\s,]+", _arg(args, "codes", "") or "") if c.strip()]
        codes = sorted(set(c for c in codes if re.match(r"^[A-Z]{2}$", c)))
        if mode != "off" and not codes:
            return _err("Select at least one country")
        if mode != "off" and not os.path.isdir(GEO_DIR + "/cc"):
            return _err("The country database is not downloaded yet. Click 'Update database' first.")
        paths = [p.strip() for p in (_arg(args, "exempt_paths", "") or "").splitlines() if p.strip()]
        for p in paths:
            if not PATH_SAFE_RE.match(p):
                return _err("Invalid exempt path: " + p)
        cfg["country"] = {"mode": mode, "list": codes, "exempt_paths": paths}
        return self._save_apply(cfg, "Country rules saved")

    def update_geo(self, args):
        if _shell("pgrep -f '[m]odsec_waf/lib/geo.py' || true").strip():
            return _err("The country database update is already running")
        public.ExecShell("nohup {} {}/lib/geo.py update > {}/geo.log 2>&1 &".format(PY, PLUGIN_DIR, LOG_DIR))
        return _ok("Downloading the DB-IP country database in the background (1-2 minutes)")

    def lookup_ip(self, args):
        ip = _norm_ip(_arg(args, "ip", ""))
        if not ip:
            return _err("Invalid IP")
        sys.path.insert(0, PLUGIN_DIR + "/lib")
        import geo
        return {"ip": ip, "country": geo.lookup(ip) or ""}

    # ------------------------------------------------------------------ URL allow list
    def get_url_allow(self, args):
        return {"list": self._load()["url_allow"], "sites": [s["name"] for s in self._panel_sites()]}

    def _check_url_entry(self, url, match, site):
        if match not in ("prefix", "exact", "regex"):
            return "Invalid match type"
        if match == "regex":
            if not url or len(url) > 300 or re.search(r"[\"\r\n]", url):
                return "Invalid regular expression"
            try:
                re.compile(url)
            except re.error as e:
                return "Invalid regular expression: {}".format(e)
        elif not PATH_SAFE_RE.match(url or ""):
            return "The path must start with / and contain only URL-safe characters"
        if site and site not in [s["name"] for s in self._panel_sites()]:
            return "Unknown site"
        return None

    def add_url_allow(self, args):
        url = (_arg(args, "url", "") or "").strip()
        match = _arg(args, "match", "prefix")
        site = _arg(args, "site_name", "") or ""
        e = self._check_url_entry(url, match, site)
        if e:
            return _err(e)
        cfg = self._load()
        cfg["url_allow"].append({"id": public.GetRandomString(8), "url": url, "match": match, "site": site,
                                 "note": (_arg(args, "note", "") or "")[:200], "time": int(time.time())})
        return self._save_apply(cfg, "URL added to the allow list")

    def del_url_allow(self, args):
        uid = _arg(args, "item_id", "")
        cfg = self._load()
        cfg["url_allow"] = [x for x in cfg["url_allow"] if x.get("id") != uid]
        return self._save_apply(cfg, "Removed")

    # ------------------------------------------------------------------ rate limiting
    def get_rate_rules(self, args):
        self._collect()
        cfg = self._load()
        rules = cfg["rate_rules"]
        by_name = dict((r["name"], r) for r in rules)
        horizon = max([max(int(r["window"]), int(r.get("penalty") or 0)) for r in rules] + [600])
        recent = []
        try:
            db = self._db()
            now = int(time.time())
            for ip, country, msg, first, last, n, act in db.execute(
                    "SELECT ip, MAX(country), rule_msg, MIN(ts), MAX(ts), COUNT(*), MAX(action) FROM events "
                    "WHERE category='Rate limit' AND ts>=? GROUP BY ip, rule_msg ORDER BY MAX(ts) DESC LIMIT 200", (now - horizon,)):
                m = re.search(r"\[(.+?)\]", msg or "")
                rule = by_name.get(m.group(1)) if m else None
                hold = int(rule.get("penalty") or 0) or int(rule["window"]) if rule else 60
                recent.append({"ip": ip, "country": country or "", "rule": m.group(1) if m else (msg or ""), "first": first, "last": last,
                               "episodes": n, "action": act, "until": last + hold, "active": last + hold > now})
            db.close()
        except Exception:
            pass
        return {"rules": rules, "recent": recent, "sites": [x["name"] for x in self._panel_sites()],
                "windows": list(RATE_WINDOWS), "methods": list(RATE_METHODS), "now": int(time.time())}

    def save_rate_rule(self, args):
        cfg = self._load()
        rid = (_arg(args, "rule_id", "") or "").strip()
        name = (_arg(args, "rule_name", "") or "").strip()
        if not RATE_NAME_RE.match(name):
            return _err("Name: 1-60 letters, digits, spaces, - _ . ( ) /")
        if any(r["name"] == name and r["id"] != rid for r in cfg["rate_rules"]):
            return _err("A rule with this name already exists")
        site = _arg(args, "site_name", "") or ""
        path = (_arg(args, "path", "") or "").strip()
        match = _arg(args, "match", "prefix") if path else ""
        if path:
            e = self._check_url_entry(path, match, site)
            if e:
                return _err(e)
        elif site and site not in [x["name"] for x in self._panel_sites()]:
            return _err("Unknown site")
        methods = [m for m in re.split(r"[\s,]+", (_arg(args, "methods", "") or "").upper()) if m]
        if any(m not in RATE_METHODS for m in methods):
            return _err("Invalid HTTP method")
        window = _int(_arg(args, "window", 60), 60)
        if window not in RATE_WINDOWS:
            return _err("Window must be one of " + ", ".join(str(w) for w in RATE_WINDOWS) + " seconds")
        action = _arg(args, "rule_action", "block")
        if action not in ("block", "count"):
            return _err("Invalid action")
        if _int(_arg(args, "limit", 0), 0) < 10:
            return _err("The limit must be at least 10 requests")
        rule = {"id": rid or public.GetRandomString(8), "name": name, "enabled": _bool(_arg(args, "enabled", "1")),
                "site": site, "path": path, "match": match, "methods": methods,
                "count_static": _bool(_arg(args, "count_static", "0")),
                "limit": _int(_arg(args, "limit", 600), 600, 10, 10000000), "window": window, "action": action,
                "penalty": 0 if action == "count" else _int(_arg(args, "penalty", 0), 0, 0, 86400 * 30),
                "status": _int(_arg(args, "status", 429), 429, 400, 599)}
        if not re.match(r"^[A-Za-z0-9]{1,16}$", rule["id"]):
            return _err("Invalid rule id")
        rules = cfg["rate_rules"]
        for k, r in enumerate(rules):
            if r["id"] == rule["id"]:
                rules[k] = rule
                break
        else:
            if len(rules) >= 50:
                return _err("Maximum 50 rate rules")
            rules.append(rule)
        return self._save_apply(cfg, "Rate rule '{}' saved".format(name))

    def del_rate_rule(self, args):
        rid = _arg(args, "rule_id", "")
        cfg = self._load()
        cfg["rate_rules"] = [r for r in cfg["rate_rules"] if r["id"] != rid]
        return self._save_apply(cfg, "Rate rule removed")

    def toggle_rate_rule(self, args):
        rid = _arg(args, "rule_id", "")
        cfg = self._load()
        for r in cfg["rate_rules"]:
            if r["id"] == rid:
                r["enabled"] = _bool(_arg(args, "enabled", "0"))
                return self._save_apply(cfg, "Rate rule '{}' {}".format(r["name"], "enabled" if r["enabled"] else "disabled"))
        return _err("Rule not found")

    def clear_cc_bans(self, args):
        n = 0
        d = DATA_DIR + "/data"
        if os.path.isdir(d):
            for fn in os.listdir(d):
                if re.match(r"^[\w\-]+-ip\.(dir|pag)$", fn):
                    os.remove(os.path.join(d, fn))
                    n += 1
        public.WriteLog("ModSecurity WAF", "Rate limit counters reset")
        return _ok("All rate-limit counters and bans reset")

    # ------------------------------------------------------------------ exclusions
    def _parse_rules(self, raw):
        items = [x.strip() for x in re.split(r"[\s,]+", raw or "") if x.strip()]
        if not items:
            return None, "Enter at least one rule ID, range (942100-942999) or tag:attack-sqli"
        for x in items:
            if not (RULES_RE.match(x) or TAG_RE.match(x)):
                return None, "Invalid rule: " + x
        return items, None

    def add_exclusion(self, args):
        rules, e = self._parse_rules(_arg(args, "rules", ""))
        if e:
            return _err(e)
        target = (_arg(args, "target", "") or "").strip()
        if target and not TARGET_RE.match(target):
            return _err("Invalid target. Examples: ARGS:comment, REQUEST_COOKIES:session, ARGS_NAMES")
        url = (_arg(args, "url", "") or "").strip()
        match = _arg(args, "match", "prefix")
        site = _arg(args, "site_name", "") or ""
        if url:
            e = self._check_url_entry(url, match, site)
            if e:
                return _err(e)
        elif site and site not in [s["name"] for s in self._panel_sites()]:
            return _err("Unknown site")
        cfg = self._load()
        item = {"id": public.GetRandomString(8), "rules": rules, "target": target, "url": url, "match": match,
                "site": site, "note": (_arg(args, "note", "") or "")[:200], "time": int(time.time())}
        cfg["exclusions"].append(item)
        return self._save_apply(cfg, "Exclusion added")

    def del_exclusion(self, args):
        uid = _arg(args, "item_id", "")
        cfg = self._load()
        cfg["exclusions"] = [x for x in cfg["exclusions"] if x.get("id") != uid]
        return self._save_apply(cfg, "Exclusion removed")

    # ------------------------------------------------------------------ custom rules
    def save_custom_rules(self, args):
        body = _arg(args, "rules", "") or ""
        if len(body) > 512 * 1024:
            return _err("Too large")
        for m in re.finditer(r"\bid\s*:\s*'?(\d+)", body):
            i = int(m.group(1))
            if 4100000 <= i <= 4199999 or 900000 <= i <= 999999:
                return _err("Rule id {} is reserved (4100000-4199999 plugin, 900000-999999 CRS). Use 1-99999 or 1000000-3999999.".format(i))
        if re.search(r"^\s*(Include|IncludeOptional|LoadModule|SecAuditLog|SecDataDir|SecTmpDir|SecUploadDir|SecDebugLog|SecRuleEngine)\b",
                     body, re.M | re.I):
            return _err("Include/LoadModule and engine/log path directives are not allowed in custom rules")
        old = public.ReadFile(CONF_DIR + "/custom.conf") if os.path.exists(CONF_DIR + "/custom.conf") else ""
        public.WriteFile(CONF_DIR + "/custom.conf", body)
        r = self._apply(self._load())
        if not r["status"]:
            public.WriteFile(CONF_DIR + "/custom.conf", old or "")
            self._apply(self._load())
            return r
        return _ok("Custom rules saved and Apache reloaded")

    # ------------------------------------------------------------------ apply
    def _save_apply(self, cfg, msg):
        old = self._load()
        self._save(cfg)
        r = self._apply(cfg)
        if not r["status"]:
            self._save(old)
            self._apply(old)
            return r
        public.WriteLog("ModSecurity WAF", msg)
        return _ok(msg + (" (Apache reloaded)" if r.get("reloaded") else ""))

    def _site_rx(self, domains):
        parts = []
        for d in domains:
            d = d.lower().strip()
            if not DOMAIN_RE.match(d):
                continue
            parts.append(_rx_escape(d).replace("\\*", "[^.]+"))
        return "^(?:" + "|".join(parts) + ")$" if parts else None

    def _write_list(self, path, items):
        public.WriteFile(path, "\n".join(items) + ("\n" if items else ""))
        os.chmod(path, 0o644)

    def _generate(self, cfg, out):
        """Generate all ModSecurity config files for cfg into directory `out`."""
        os.makedirs(out, exist_ok=True)
        if os.path.exists(CONF_DIR + "/unicode.mapping"):
            shutil.copy(CONF_DIR + "/unicode.mapping", out + "/unicode.mapping")
        if os.path.exists(CONF_DIR + "/custom.conf"):
            shutil.copy(CONF_DIR + "/custom.conf", out + "/custom.conf")
        else:
            public.WriteFile(out + "/custom.conf", "# Custom ModSecurity rules (managed from the panel)\n")
        sites = dict((s["name"], s) for s in self._panel_sites())
        body_limit = int(cfg["body_limit_mb"]) * 1024 * 1024
        deny = int(cfg.get("deny_status", 403))

        # --- main.conf
        m = []
        m.append("# Generated by the ModSecurity WAF aaPanel plugin - do not edit, changes are overwritten")
        m.append("SecRuleEngine On")
        m.append("SecRequestBodyAccess On")
        m.append("SecRequestBodyLimit {}".format(body_limit))
        m.append("SecRequestBodyNoFilesLimit {}".format(min(body_limit, 1024 * 1024)))
        m.append("SecRequestBodyLimitAction ProcessPartial")
        m.append("SecRequestBodyJsonDepthLimit 512" if self._modsec_at_least("2.9.6") else "")
        m.append('SecRule REQUEST_HEADERS:Content-Type "^(?:application(?:/soap\\+|/)|text/)xml" '
                 '"id:200000,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"')
        m.append('SecRule REQUEST_HEADERS:Content-Type "^application/json" '
                 '"id:200001,phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"')
        m.append('SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,log,deny,status:400,'
                 'msg:\'Failed to parse request body.\',logdata:\'%{reqbody_error_msg}\',severity:2,chain"')
        m.append('    SecRule TX:MODSEC_WAF_MONITOR "!@eq 1" "t:none"')
        m.append("SecResponseBodyAccess {}".format("On" if cfg.get("response_inspection") else "Off"))
        m.append("SecResponseBodyMimeType text/plain text/html text/xml application/json")
        m.append("SecResponseBodyLimit 1048576")
        m.append("SecResponseBodyLimitAction ProcessPartial")
        m.append("SecPcreMatchLimit 100000")
        m.append("SecPcreMatchLimitRecursion 100000")
        m.append("SecTmpDir {}/tmp".format(DATA_DIR))
        m.append("SecDataDir {}/data".format(DATA_DIR))
        m.append("SecArgumentSeparator &")
        m.append("SecCookieFormat 0")
        if os.path.exists(out + "/unicode.mapping"):
            m.append("SecUnicodeMapFile {}/unicode.mapping 20127".format(CONF_DIR))
        m.append("SecStatusEngine Off")
        m.append("SecAuditEngine RelevantOnly")
        m.append('SecAuditLogRelevantStatus "^(?:5|4(?!04))"')
        m.append("SecAuditLogParts ABCFHZ")
        m.append("SecAuditLogType Serial")
        m.append("SecAuditLogFormat JSON")
        m.append("SecAuditLog {}/audit.log".format(LOG_DIR))
        m.append("Include {}/crs-setup.conf".format(CONF_DIR))
        m.append("Include {}/pre.conf".format(CONF_DIR))
        rules_dir = CRS_DIR + "/rules"
        files = list(ALWAYS_FILES_PRE)
        for key, _t, _d, fl in CATEGORIES:
            if key == "leakage":
                continue
            if cfg["categories"].get(key, True):
                files += fl
        files += ALWAYS_FILES_MID
        if cfg.get("response_inspection") and cfg["categories"].get("leakage"):
            files += CATEGORIES[-1][3]
        files += ALWAYS_FILES_POST
        for f in files:
            if os.path.exists(rules_dir + "/" + f):
                m.append("Include {}/{}".format(rules_dir, f))
        m.append("Include {}/post.conf".format(CONF_DIR))
        m.append("Include {}/custom.conf".format(CONF_DIR))
        public.WriteFile(out + "/main.conf", "\n".join(x for x in m if x) + "\n")

        # --- crs-setup.conf
        pl = int(cfg["paranoia"])
        cs = [
            "# Generated by the ModSecurity WAF aaPanel plugin",
            'SecDefaultAction "phase:1,log,auditlog,pass"',
            'SecDefaultAction "phase:2,log,auditlog,pass"',
            'SecAction "id:900000,phase:1,pass,t:none,nolog,tag:\'OWASP_CRS\',ver:\'OWASP_CRS/4\',setvar:tx.blocking_paranoia_level={}"'.format(pl),
            'SecAction "id:900110,phase:1,pass,t:none,nolog,tag:\'OWASP_CRS\',ver:\'OWASP_CRS/4\',setvar:tx.inbound_anomaly_score_threshold={},setvar:tx.outbound_anomaly_score_threshold={}"'.format(
                int(cfg["inbound_threshold"]), int(cfg["outbound_threshold"])),
            'SecAction "id:900990,phase:1,pass,t:none,nolog,tag:\'OWASP_CRS\',ver:\'OWASP_CRS/4\',setvar:tx.crs_setup_version={}"'.format(self._crs_setup_version()),
        ]
        public.WriteFile(out + "/crs-setup.conf", "\n".join(cs) + "\n")

        # --- lists
        self._write_list(out + "/ip_allow.txt", [x["ip"] for x in cfg["ip_allow"]])
        self._write_list(out + "/ip_block.txt", [x["ip"] for x in cfg["ip_block"]])
        country = cfg["country"]
        geo_file = None
        if country["mode"] in ("block", "allow") and country["list"]:
            nets = []
            for cc in country["list"]:
                f = GEO_DIR + "/cc/" + cc + ".txt"
                if os.path.exists(f):
                    nets += [l.strip() for l in open(f) if l.strip()]
            if country["mode"] == "allow":
                nets += ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1", "fc00::/7"]
            self._write_list(out + "/geo.txt", nets)
            geo_file = CONF_DIR + "/geo.txt"
        else:
            self._write_list(out + "/geo.txt", [])

        # --- pre.conf (phase 1, before CRS)
        p = ["# Generated by the ModSecurity WAF aaPanel plugin - do not edit"]
        # 1. IP allow list: bypass the WAF completely
        if cfg["ip_allow"]:
            p.append('SecRule REMOTE_ADDR "@ipMatchFromFile {}/ip_allow.txt" "id:4100100,phase:1,t:none,allow,nolog,ctl:ruleEngine=Off"'.format(CONF_DIR))
        # 2. URL allow list
        rid = 4102000
        for u in cfg["url_allow"]:
            rid += 1
            p += self._url_rule(rid, u, "allow", "ctl:ruleEngine=Off", sites)
        # 3. sites switched off
        rid = 4101000
        for name, sc in sorted(cfg["sites"].items()):
            if name not in sites:
                continue
            rx = self._site_rx(sites[name]["domains"])
            if not rx:
                continue
            if sc.get("mode") == "off":
                rid += 1
                p.append('SecRule SERVER_NAME "@rx {}" "id:{},phase:1,t:none,t:lowercase,allow,nolog,ctl:ruleEngine=Off"'.format(_esc(rx), rid))
        # 4. IP block list
        if cfg["ip_block"]:
            p.append('SecRule REMOTE_ADDR "@ipMatchFromFile {}/ip_block.txt" "id:4100110,phase:1,t:none,deny,status:{},log,auditlog,'
                     'msg:\'IP address in block list\',logdata:\'%{{REMOTE_ADDR}}\',tag:\'modsec_waf\',tag:\'modsec_waf/ip-block\',severity:2"'.format(CONF_DIR, deny))
        # 5. country
        if geo_file:
            p.append("SecMarker MODSEC_WAF_COUNTRY_BEGIN")
            rid = 4105000
            for path in country.get("exempt_paths") or []:
                rid += 1
                p.append('SecRule REQUEST_FILENAME "@beginsWith {}" "id:{},phase:1,t:none,pass,nolog,skipAfter:MODSEC_WAF_COUNTRY_END"'.format(_esc(path), rid))
            if country["mode"] == "block":
                p.append('SecRule REMOTE_ADDR "@ipMatchFromFile {}" "id:4105900,phase:1,t:none,deny,status:{},log,auditlog,'
                         'msg:\'Country blocked\',logdata:\'%{{REMOTE_ADDR}}\',tag:\'modsec_waf\',tag:\'modsec_waf/country\',severity:2"'.format(geo_file, deny))
            else:
                p.append('SecRule REMOTE_ADDR "!@ipMatchFromFile {}" "id:4105900,phase:1,t:none,deny,status:{},log,auditlog,'
                         'msg:\'Country not in allow list\',logdata:\'%{{REMOTE_ADDR}}\',tag:\'modsec_waf\',tag:\'modsec_waf/country\',severity:2"'.format(geo_file, deny))
            p.append("SecMarker MODSEC_WAF_COUNTRY_END")
        # 6. rate limiting (AWS-style: per client IP, fixed window, block while over the limit; optional penalty ban)
        p += self._rate_rules(cfg, sites)
        # 7. protection mode + paranoia (global, then per site)
        p.append('SecAction "id:4100001,phase:1,t:none,pass,nolog,setvar:tx.modsec_waf_monitor={}"'.format(1 if cfg["mode"] == "detect" else 0))
        rid = 4101500
        for name, sc in sorted(cfg["sites"].items()):
            if name not in sites:
                continue
            rx = self._site_rx(sites[name]["domains"])
            if not rx:
                continue
            acts = []
            if sc.get("mode") == "detect":
                acts.append("setvar:tx.modsec_waf_monitor=1")
            elif sc.get("mode") == "block":
                acts.append("setvar:tx.modsec_waf_monitor=0")
            if int(sc.get("paranoia") or 0) > 0:
                acts.append("setvar:tx.blocking_paranoia_level={}".format(int(sc["paranoia"])))
            if acts:
                rid += 1
                p.append('SecRule SERVER_NAME "@rx {}" "id:{},phase:1,t:none,t:lowercase,pass,nolog,{}"'.format(_esc(rx), rid, ",".join(acts)))
        p.append('SecRule TX:MODSEC_WAF_MONITOR "@eq 1" "id:4100002,phase:1,t:none,pass,nolog,'
                 'setvar:tx.modsec_waf_threshold_in=%{tx.inbound_anomaly_score_threshold},'
                 'setvar:tx.inbound_anomaly_score_threshold=1000000,setvar:tx.outbound_anomaly_score_threshold=1000000"')
        # 8. rule exclusions that need runtime control (URL/site scoped)
        rid = 4103000
        post = ["# Generated by the ModSecurity WAF aaPanel plugin - do not edit"]
        for ex in cfg["exclusions"]:
            ctl = []
            for r in ex["rules"]:
                if r.startswith("tag:"):
                    ctl.append("ctl:ruleRemoveTargetByTag={};{}".format(r[4:], ex["target"]) if ex["target"]
                               else "ctl:ruleRemoveByTag={}".format(r[4:]))
                else:
                    ctl.append("ctl:ruleRemoveTargetById={};{}".format(r, ex["target"]) if ex["target"]
                               else "ctl:ruleRemoveById={}".format(r))
            if ex.get("url") or ex.get("site"):
                rid += 1
                if ex.get("url"):
                    p += self._url_rule(rid, ex, "pass", ",".join(ctl), sites)
                else:
                    rx = self._site_rx(sites.get(ex["site"], {}).get("domains", []))
                    if rx:
                        p.append('SecRule SERVER_NAME "@rx {}" "id:{},phase:1,t:none,t:lowercase,pass,nolog,{}"'.format(_esc(rx), rid, ",".join(ctl)))
            else:
                for r in ex["rules"]:
                    if r.startswith("tag:"):
                        if ex["target"]:
                            post.append('SecRuleUpdateTargetByTag "{}" "!{}"'.format(_esc(r[4:]), ex["target"]))
                        else:
                            post.append('SecRuleRemoveByTag "{}"'.format(_esc(r[4:])))
                    else:
                        if ex["target"]:
                            post.append('SecRuleUpdateTargetById {} "!{}"'.format(r, ex["target"]))
                        else:
                            post.append("SecRuleRemoveById {}".format(r))
        if deny != 403:
            post.append('SecRuleUpdateActionById 949110 "status:{}"'.format(deny))
            post.append('SecRuleUpdateActionById 959100 "status:{}"'.format(deny))
        public.WriteFile(out + "/pre.conf", "\n".join(p) + "\n")
        public.WriteFile(out + "/post.conf", "\n".join(post) + "\n")

    def _rate_rules(self, cfg, sites):
        rules = [r for r in cfg.get("rate_rules", []) if r.get("enabled")]
        if not rules:
            return []
        out = ["SecMarker MODSEC_WAF_RATE_BEGIN",
               'SecAction "id:4104001,phase:1,t:none,pass,nolog,initcol:ip=%{REMOTE_ADDR}"']
        for n, r in enumerate(rules[:50], start=1):
            base = 4104000 + n * 10
            key = "rl" + re.sub(r"[^A-Za-z0-9]", "", r["id"]).lower()
            limit, window = int(r["limit"]), int(r["window"])
            penalty = int(r.get("penalty") or 0) if r.get("action") == "block" else 0
            status = int(r.get("status") or 429)
            act = "deny,status:{}".format(status) if r.get("action") == "block" else "pass"
            retry = penalty or window
            # scope -> tx.<key>=1
            conds = []
            if r.get("path"):
                op = {"exact": "@streq", "regex": "@rx"}.get(r.get("match"), "@beginsWith")
                conds.append(('REQUEST_FILENAME', '{} {}'.format(op, _esc(r["path"])), "t:none"))
            if r.get("site"):
                rx = self._site_rx(sites.get(r["site"], {}).get("domains", []))
                if not rx:
                    continue
                conds.append(("SERVER_NAME", "@rx " + _esc(rx), "t:none,t:lowercase"))
            if r.get("methods"):
                conds.append(("REQUEST_METHOD", "@within " + " ".join(r["methods"]), "t:none"))
            if not r.get("count_static"):
                conds.append(("REQUEST_FILENAME", "!@rx " + STATIC_RX, "t:none,t:lowercase"))
            setv = "setvar:tx.{}=1".format(key)
            if not conds:
                out.append('SecAction "id:{},phase:1,t:none,pass,nolog,{}"'.format(base, setv))
            else:
                for k, (var, op, tf) in enumerate(conds):
                    last = k == len(conds) - 1
                    if k == 0:
                        out.append('SecRule {} "{}" "id:{},phase:1,{},pass,nolog,{}"'.format(var, op, base, tf, setv if last else "chain"))
                    else:
                        out.append('    SecRule {} "{}" "{}{}"'.format(var, op, tf, "," + setv if last else ",chain"))
            tag = "tag:'modsec_waf',tag:'modsec_waf/ratelimit',severity:2"
            label = r["name"].replace("'", "")
            if penalty:
                out.append('SecRule TX:{k} "@eq 1" "id:{i},phase:1,t:none,{a},nolog,noauditlog,ctl:auditEngine=Off,setenv:MODSEC_WAF_RETRY={p},chain"'.format(k=key.upper(), i=base + 1, a=act, p=penalty))
                out.append('    SecRule IP:{k}_BAN "@eq 1" "t:none"'.format(k=key.upper()))
            out.append('SecRule TX:{k} "@eq 1" "id:{i},phase:1,t:none,pass,nolog,chain"'.format(k=key.upper(), i=base + 2))
            out.append('    SecRule &IP:{k}_C "@eq 0" "t:none,setvar:ip.{kl}_c=0,expirevar:ip.{kl}_c={w}"'.format(k=key.upper(), kl=key, w=window))
            out.append('SecRule TX:{k} "@eq 1" "id:{i},phase:1,t:none,pass,nolog,setvar:ip.{kl}_c=+1"'.format(k=key.upper(), i=base + 3, kl=key))
            first_extra = "setvar:ip.{kl}_l=1,expirevar:ip.{kl}_l={e}".format(kl=key, e=penalty or window)
            if penalty:
                first_extra += ",setvar:ip.{kl}_ban=1,expirevar:ip.{kl}_ban={p}".format(kl=key, p=penalty)
            out.append(('SecRule TX:{k} "@eq 1" "id:{i},phase:1,t:none,{a},log,auditlog,msg:\'Rate limit exceeded [{n}]: more than {l} requests in {w} s\','
                        'logdata:\'%{{ip.{kl}_c}} requests in the current window\',{tag},setenv:MODSEC_WAF_RETRY={r},chain"').format(
                k=key.upper(), i=base + 4, a=act, n=label, l=limit, w=window, kl=key, tag=tag, r=retry))
            out.append('    SecRule IP:{k}_C "@gt {l}" "t:none,chain"'.format(k=key.upper(), l=limit))
            out.append('    SecRule &IP:{k}_L "@eq 0" "t:none,{x}"'.format(k=key.upper(), x=first_extra))
            # repeat hits: no error-log line and no audit entry (429 is a "relevant" status and would be audit-logged otherwise)
            out.append('SecRule TX:{k} "@eq 1" "id:{i},phase:1,t:none,{a},nolog,noauditlog,ctl:auditEngine=Off,setenv:MODSEC_WAF_RETRY={r},chain"'.format(
                k=key.upper(), i=base + 5, a=act, r=retry))
            out.append('    SecRule IP:{k}_C "@gt {l}" "t:none"'.format(k=key.upper(), l=limit))
        out.append("SecMarker MODSEC_WAF_RATE_END")
        return out

    def _url_rule(self, rid, u, disruptive, extra, sites):
        """Rule matching a URL (optionally on one site). `disruptive` = allow|pass, `extra` = ctl/setvar actions."""
        url = u["url"]
        if u.get("match") == "exact":
            op = '@streq {}'.format(_esc(url))
        elif u.get("match") == "regex":
            op = '@rx {}'.format(_esc(url))
        else:
            op = '@beginsWith {}'.format(_esc(url))
        site_rx = self._site_rx(sites.get(u["site"], {}).get("domains", [])) if u.get("site") else None
        if u.get("site") and not site_rx:
            return []
        if site_rx:
            return ['SecRule REQUEST_FILENAME "{}" "id:{},phase:1,t:none,{},nolog,chain"'.format(op, rid, disruptive),
                    '    SecRule SERVER_NAME "@rx {}" "t:none,t:lowercase,{}"'.format(_esc(site_rx), extra)]
        return ['SecRule REQUEST_FILENAME "{}" "id:{},phase:1,t:none,{},nolog,{}"'.format(op, rid, disruptive, extra)]

    def _crs_setup_version(self):
        try:
            m = re.search(r"setvar:tx\.crs_setup_version=(\d+)", public.ReadFile(CRS_DIR + "/crs-setup.conf.example") or "")
            if m:
                return int(m.group(1))
        except Exception:
            pass
        v = self._read_state("crs_version")
        try:
            return int(v.replace(".", "")[:4].ljust(3, "0"))
        except Exception:
            return 400

    def _modsec_at_least(self, v):
        cur = self._read_state("modsec_version")
        try:
            return [int(x) for x in cur.split(".")] >= [int(x) for x in v.split(".")]
        except Exception:
            return False

    def _include_body(self):
        return """# ModSecurity WAF (aaPanel plugin) - generated, do not edit
<IfFile {so}>
    <IfModule !unique_id_module>
        LoadModule unique_id_module modules/mod_unique_id.so
    </IfModule>
    <IfModule !security2_module>
        LoadModule security2_module modules/mod_security2.so
    </IfModule>
</IfFile>
<IfModule security2_module>
    <IfFile {conf}/main.conf>
        Include {conf}/main.conf
    </IfFile>
</IfModule>
<IfModule headers_module>
    Header always set Retry-After "%{{MODSEC_WAF_RETRY}}e" env=MODSEC_WAF_RETRY
</IfModule>
""".format(so=MODULE_SO, conf=CONF_DIR)

    def _write_site_modes(self, cfg):
        """host -> effective CRS mode (block|detect) for the log collector's labelling."""
        hosts = {}
        try:
            for s in self._panel_sites():
                m = (cfg["sites"].get(s["name"]) or {}).get("mode", "inherit")
                if m in ("block", "detect"):
                    for d in s["domains"]:
                        hosts[d.lower()] = m
        except Exception:
            pass
        public.WriteFile(STATE_DIR + "/site_modes.json", json.dumps({"global": cfg.get("mode", "detect"), "hosts": hosts}))

    def _configtest(self):
        out = _shell(APACHE + "/bin/httpd -t 2>&1")
        return ("Syntax OK" in out), out.strip()

    def _apply(self, cfg):
        """Generate config, swap it in, test Apache, roll back on failure, reload."""
        if not self._apache_installed():
            return _err("Apache is not installed")
        for d in (DATA_DIR + "/tmp", DATA_DIR + "/data", LOG_DIR):
            os.makedirs(d, exist_ok=True)
            public.ExecShell("chown www:www {} && chmod 750 {}".format(d, d))
        new_dir = CONF_DIR + ".new"
        bak_dir = CONF_DIR + ".bak"
        shutil.rmtree(new_dir, ignore_errors=True)
        try:
            self._generate(cfg, new_dir)
        except Exception as e:
            shutil.rmtree(new_dir, ignore_errors=True)
            return _err("Config generation failed: {}".format(e))
        include_before = public.ReadFile(INCLUDE_FILE) if os.path.exists(INCLUDE_FILE) else None
        shutil.rmtree(bak_dir, ignore_errors=True)
        if os.path.exists(CONF_DIR):
            os.rename(CONF_DIR, bak_dir)
        os.rename(new_dir, CONF_DIR)
        want_include = bool(cfg.get("enabled")) and self._module_ok() and self._crs_ok()
        if want_include:
            public.WriteFile(INCLUDE_FILE, self._include_body())
        elif os.path.exists(INCLUDE_FILE):
            os.remove(INCLUDE_FILE)
        public.ExecShell("chmod -R go-w {} && chmod 644 {}/*.txt {}/*.conf 2>/dev/null".format(CONF_DIR, CONF_DIR, CONF_DIR))
        self._write_site_modes(cfg)
        ok, out = self._configtest()
        if not ok:
            # roll back
            shutil.rmtree(CONF_DIR, ignore_errors=True)
            if os.path.exists(bak_dir):
                os.rename(bak_dir, CONF_DIR)
            if include_before is None:
                if os.path.exists(INCLUDE_FILE):
                    os.remove(INCLUDE_FILE)
            else:
                public.WriteFile(INCLUDE_FILE, include_before)
            return _err("Apache configuration test failed, changes were rolled back:\n" + out[-1500:])
        include_after = public.ReadFile(INCLUDE_FILE) if os.path.exists(INCLUDE_FILE) else None
        reloaded = False
        if want_include or include_before != include_after:
            public.serviceReload()
            if include_before is None and include_after is not None:
                # ModSecurity 2 does not create its global (audit log) mutexes when it is first loaded by a
                # graceful reload ("Audit log: Global mutex was not created"); a second reload fixes that.
                time.sleep(2)
                public.serviceReload()
            reloaded = True
        return {"status": True, "msg": "ok", "reloaded": reloaded}

    def apply_now(self, args):
        r = self._apply(self._load())
        return _ok("Configuration regenerated and Apache reloaded") if r["status"] else r

    def config_test(self, args):
        ok, out = self._configtest()
        return {"status": ok, "msg": out}

    # ------------------------------------------------------------------ logs / database
    def _db(self):
        sys.path.insert(0, PLUGIN_DIR + "/lib")
        import collector
        return collector.open_db()

    def _collect(self):
        try:
            sys.path.insert(0, PLUGIN_DIR + "/lib")
            import collector
            collector.run(quiet=True, block=False)
        except Exception:
            pass

    def _range(self, args):
        now = int(time.time())
        rng = _arg(args, "range", "today")
        lt = time.localtime(now)
        midnight = int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))
        if rng == "today":
            return midnight, now + 60, "hour"
        if rng == "yesterday":
            return midnight - 86400, midnight, "hour"
        if rng == "24h":
            return now - 86400, now + 60, "hour"
        if rng == "7d":
            return midnight - 6 * 86400, now + 60, "day"
        if rng == "30d":
            return midnight - 29 * 86400, now + 60, "day"
        if rng == "custom":
            try:
                s = int(time.mktime(time.strptime(_arg(args, "start", ""), "%Y-%m-%d")))
                e = int(time.mktime(time.strptime(_arg(args, "end", ""), "%Y-%m-%d"))) + 86400
                return s, e, "day" if e - s > 2 * 86400 else "hour"
            except Exception:
                pass
        return midnight, now + 60, "hour"

    def _site_hosts(self, name):
        """All domains of a panel site (logs store the Host header), or the value itself if it is a plain host."""
        for s in self._panel_sites():
            if s["name"] == name:
                return s["domains"]
        return [name.lower()]

    def get_overview(self, args):
        self._collect()
        start, end, gran = self._range(args)
        db = self._db()
        q = lambda sql, p=(): db.execute(sql, p).fetchall()
        w = "ts>=? AND ts<?"
        pr = (start, end)
        site = (_arg(args, "site_name", "") or "").strip()
        if site:
            hosts = self._site_hosts(site)
            w += " AND site IN ({})".format(",".join("?" * len(hosts)))
            pr = pr + tuple(hosts)
        totals = dict((r[0], r[1]) for r in q("SELECT action, COUNT(*) FROM events WHERE {} GROUP BY action".format(w), pr))
        uniq = q("SELECT COUNT(DISTINCT ip) FROM events WHERE {} AND action IN ('blocked','server','monitored')".format(w), pr)[0][0]
        fmt = "%Y-%m-%d %H:00" if gran == "hour" else "%Y-%m-%d"
        step = 3600 if gran == "hour" else 86400
        buckets = []
        t = start - (start % 3600 if gran == "hour" else 0)
        while t < end and len(buckets) < 800:
            buckets.append(time.strftime(fmt, time.localtime(t)))
            t += step
        series = {"blocked": {}, "monitored": {}}
        for ts, action in q("SELECT ts, action FROM events WHERE {} AND action IN ('blocked','server','monitored')".format(w), pr):
            k = time.strftime(fmt, time.localtime(ts))
            action = "blocked" if action == "server" else action
            series[action][k] = series[action].get(k, 0) + 1
        sel = "action IN ('blocked','server','monitored')"
        top = lambda col, n=10: [{"key": r[0] or "-", "count": r[1]} for r in
                                 q("SELECT {c}, COUNT(*) c FROM events WHERE {w} AND {s} GROUP BY {c} ORDER BY c DESC LIMIT {n}".format(c=col, w=w, s=sel, n=n), pr)]
        top_ips = [{"key": r[0], "country": r[1] or "", "count": r[2], "blocked": r[3]} for r in
                   q("SELECT ip, MAX(country), COUNT(*) c, SUM(action='blocked') FROM events WHERE {} AND {} GROUP BY ip ORDER BY c DESC LIMIT 10".format(w, sel), pr)]
        top_rules = [{"key": r[0], "msg": r[1], "count": r[2]} for r in
                     q("SELECT rule_id, MAX(rule_msg), COUNT(*) c FROM events WHERE {} AND {} GROUP BY rule_id ORDER BY c DESC LIMIT 10".format(w, sel), pr)]
        categories = top("category", 12)
        top_urls = top("site || ' ' || uri", 10)
        top_sites = top("site", 10)
        top_countries = top("country", 10)
        cfg = self._load()
        db.close()
        st = self.get_status(None)
        return {
            "status": st,
            "range": [start, end],
            "site": site,
            "sites": [x["name"] for x in self._panel_sites()],
            "totals": {"blocked": totals.get("blocked", 0) + totals.get("server", 0), "blocked_server": totals.get("server", 0),
                       "monitored": totals.get("monitored", 0), "counted": totals.get("counted", 0),
                       "logged": totals.get("logged", 0), "ips": uniq},
            "monitor_in_use": (((cfg["sites"].get(site) or {}).get("mode", "inherit") if site else None) == "detect"
                               or (site and (cfg["sites"].get(site) or {}).get("mode", "inherit") == "inherit" and cfg["mode"] == "detect")
                               or (not site and (cfg["mode"] == "detect" or any(sc.get("mode") == "detect" for sc in cfg["sites"].values())))),
            "chart": {"labels": buckets, "blocked": [series["blocked"].get(b, 0) for b in buckets],
                      "monitored": [series["monitored"].get(b, 0) for b in buckets]},
            "categories": categories,
            "top_ips": top_ips,
            "top_urls": top_urls,
            "top_rules": top_rules,
            "top_sites": top_sites,
            "top_countries": top_countries,
            "lists": {"allow": len(cfg["ip_allow"]), "block": len(cfg["ip_block"]), "exclusions": len(cfg["exclusions"]),
                      "country": cfg["country"]["mode"], "rate": sum(1 for r in cfg["rate_rules"] if r.get("enabled"))},
        }

    def _log_where(self, args):
        start, end, _g = self._range(args)
        where = ["ts>=?", "ts<?"]
        params = [start, end]
        act = _arg(args, "log_action", "attacks")
        if act == "attacks":
            where.append("action IN ('blocked','server','monitored','counted')")
        elif act in ("blocked", "monitored", "server", "counted", "logged"):
            where.append("action=?")
            params.append(act)
        site = (_arg(args, "site_name", "") or "").strip()
        if site:
            hosts = self._site_hosts(site)
            where.append("site IN ({})".format(",".join("?" * len(hosts))))
            params += hosts
        for key, col in (("ip", "ip"), ("category", "category"), ("country", "country")):
            v = (_arg(args, key, "") or "").strip()
            if v:
                where.append("{}=?".format(col))
                params.append(v)
        rule = (_arg(args, "rule_id", "") or "").strip()
        if rule:
            where.append("(',' || rule_ids || ',') LIKE ?")
            params.append("%," + rule + ",%")
        kw = (_arg(args, "keyword", "") or "").strip()
        if kw:
            where.append("(uri LIKE ? OR ua LIKE ? OR rule_msg LIKE ?)")
            params += ["%" + kw + "%"] * 3
        return " AND ".join(where), params

    def get_logs(self, args):
        self._collect()
        p = _int(_arg(args, "p", 1), 1, 1)
        rows = _int(_arg(args, "rows", 20), 20, 5, 200)
        where, params = self._log_where(args)
        db = self._db()
        count = db.execute("SELECT COUNT(*) FROM events WHERE " + where, params).fetchone()[0]
        data = []
        for r in db.execute("SELECT id, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, score, ua "
                            "FROM events WHERE {} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?".format(where), params + [rows, (p - 1) * rows]):
            data.append({"id": r[0], "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[1])), "site": r[2], "ip": r[3],
                         "country": r[4] or "", "method": r[5], "uri": r[6], "status": r[7], "action": r[8], "category": r[9],
                         "rule_id": r[10], "rule_msg": r[11], "score": r[12], "ua": r[13]})
        cats = [r[0] for r in db.execute("SELECT DISTINCT category FROM events WHERE category IS NOT NULL ORDER BY 1")]
        db.close()
        return {"data": data, "count": count, "p": p, "rows": rows, "categories": cats,
                "sites": [s["name"] for s in self._panel_sites()]}

    def get_log_detail(self, args):
        eid = _int(_arg(args, "log_id", 0), 0)
        db = self._db()
        r = db.execute("SELECT id, ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, rule_ids, score, ua, uid, detail "
                       "FROM events WHERE id=?", (eid,)).fetchone()
        db.close()
        if not r:
            return _err("Not found")
        detail = {}
        try:
            detail = json.loads(zlib.decompress(r[16]).decode("utf-8", "replace"))
        except Exception:
            pass
        sys.path.insert(0, PLUGIN_DIR + "/lib")
        import collector
        return {"id": r[0], "time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[1])), "site": r[2], "ip": r[3],
                "country": r[4], "method": r[5], "uri": r[6], "status": r[7], "action": r[8], "category": r[9],
                "rule_id": r[10], "rule_msg": r[11], "rule_ids": r[12], "score": r[13], "ua": r[14], "unique_id": r[15],
                "request": detail.get("request", {}), "response": detail.get("response", {}),
                "messages": collector.parse_messages(detail.get("audit_data", {}).get("messages", []) or []),
                "engine": detail.get("audit_data", {}).get("engine_mode", ""),
                "targets": collector.suggest_targets(detail)}

    def export_logs(self, args):
        where, params = self._log_where(args)
        db = self._db()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["time", "site", "ip", "country", "method", "uri", "status", "action", "category", "rule_id", "rule_msg", "rule_ids", "score", "user_agent"])
        for r in db.execute("SELECT ts, site, ip, country, method, uri, status, action, category, rule_id, rule_msg, rule_ids, score, ua "
                            "FROM events WHERE {} ORDER BY ts DESC LIMIT 100000".format(where), params):
            # neutralise spreadsheet formula injection from attacker-controlled values
            cells = [("'" + c) if isinstance(c, str) and c[:1] in ("=", "+", "-", "@", "\t", "\r") else c for c in r[1:]]
            w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(r[0]))] + cells)
        db.close()
        fn = "/www/server/panel/temp/modsec_waf_logs_{}.csv".format(time.strftime("%Y%m%d_%H%M%S"))
        public.WriteFile(fn, buf.getvalue())
        return _ok(fn)

    def clear_logs(self, args):
        db = self._db()
        db.execute("DELETE FROM events")
        db.commit()
        db.execute("VACUUM")
        db.close()
        public.WriteLog("ModSecurity WAF", "Attack logs cleared")
        return _ok("Logs cleared")

    def _apache_error_log(self):
        try:
            m = re.search(r'^\s*ErrorLog\s+"?([^"\s]+)', public.ReadFile(APACHE + "/conf/httpd.conf") or "", re.M)
            if m:
                p = m.group(1)
                return p if p.startswith("/") else APACHE + "/" + p
        except Exception:
            pass
        return "/www/wwwlogs/error_log"

    def get_text_log(self, args):
        which = _arg(args, "log_name", "build")
        files = {"build": LOG_DIR + "/build.log", "geo": LOG_DIR + "/geo.log", "apache": self._apache_error_log(),
                 "collector": LOG_DIR + "/collector.log"}
        f = files.get(which)
        if not f or not os.path.exists(f):
            return {"log": ""}
        return {"log": public.GetNumLines(f, 300)}
