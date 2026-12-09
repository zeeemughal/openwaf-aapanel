# SPDX-License-Identifier: Apache-2.0
"""Plugin settings: defaults, load/save and migrations of older config formats."""

import copy
import hashlib
import json
import os

from . import paths
from .validate import RATE_WINDOWS

# (key, title, description, CRS 4 rule files)
CATEGORIES = [
    (
        "scanner",
        "Scanner detection",
        "Known vulnerability scanners and bots by User-Agent",
        ["REQUEST-913-SCANNER-DETECTION.conf"],
    ),
    ("protocol", "Protocol enforcement", "Malformed / non-standard HTTP requests", ["REQUEST-920-PROTOCOL-ENFORCEMENT.conf"]),
    (
        "protocol_attack",
        "Protocol attacks",
        "HTTP request smuggling, response splitting, header injection",
        ["REQUEST-921-PROTOCOL-ATTACK.conf", "REQUEST-922-MULTIPART-ATTACK.conf"],
    ),
    ("lfi", "Local file inclusion", "Path traversal and access to OS files", ["REQUEST-930-APPLICATION-ATTACK-LFI.conf"]),
    ("rfi", "Remote file inclusion", "Including files from remote URLs", ["REQUEST-931-APPLICATION-ATTACK-RFI.conf"]),
    ("rce", "Remote code execution", "Unix/Windows shell command injection", ["REQUEST-932-APPLICATION-ATTACK-RCE.conf"]),
    ("php", "PHP injection", "PHP code, functions and wrappers in requests", ["REQUEST-933-APPLICATION-ATTACK-PHP.conf"]),
    (
        "generic",
        "Generic attacks",
        "Node.js, Ruby, Perl, SSRF and other generic injections",
        ["REQUEST-934-APPLICATION-ATTACK-GENERIC.conf"],
    ),
    (
        "xss",
        "Cross-site scripting (XSS)",
        "Script injection in parameters, headers and cookies",
        ["REQUEST-941-APPLICATION-ATTACK-XSS.conf"],
    ),
    ("sqli", "SQL injection", "SQL injection patterns, libinjection", ["REQUEST-942-APPLICATION-ATTACK-SQLI.conf"]),
    ("session", "Session fixation", "Session ID fixation attempts", ["REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf"]),
    ("java", "Java attacks", "Java deserialization, Log4Shell, Spring", ["REQUEST-944-APPLICATION-ATTACK-JAVA.conf"]),
    (
        "leakage",
        "Data leakage (responses)",
        "Error messages, source code and directory listings in responses (needs response inspection)",
        [
            "RESPONSE-950-DATA-LEAKAGES.conf",
            "RESPONSE-951-DATA-LEAKAGES-SQL.conf",
            "RESPONSE-952-DATA-LEAKAGES-JAVA.conf",
            "RESPONSE-953-DATA-LEAKAGES-PHP.conf",
            "RESPONSE-954-DATA-LEAKAGES-IIS.conf",
            "RESPONSE-955-WEB-SHELLS.conf",
            "RESPONSE-956-DATA-LEAKAGES-RUBY.conf",
        ],
    ),
]

DEFAULT_RATE_RULE = {
    "id": "default",
    "name": "All traffic",
    "enabled": False,
    "site": "",
    "path": "",
    "match": "",
    "methods": [],
    "count_static": False,
    "limit": 600,
    "window": 60,
    "action": "block",
    "penalty": 0,
    "status": 429,
}

DEFAULTS = {
    "enabled": False,
    "mode": "detect",  # detect (monitor) | block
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
    "country_sites": {},  # per-site country settings, see countries.py
    "url_allow": [],
    "rate_rules": [DEFAULT_RATE_RULE],
    "exclusions": [],
    "access_rules": [],  # IP rules per site / path, see generator.access_rules
    "monitor_until": 0,  # global Monitor mode switches to Protection at this time (0 = never)
    "sites": {},
    "log_days": 30,
    "log_max_mb": 1024,  # hard cap for the attack log database
    "log_lowscore": False,
    "auto_rebuild": True,
    "block_direct_ip": True,
    "geo_source": "user",  # country database: user (ip-location-db user-country, daily) | dbip (DB-IP Lite, monthly)
    # anonymous networks (see anon.py): per category off|monitor|block, optional exemptions, scope
    "anon": {
        "categories": {"tor": "off", "vpn": "off", "datacenter": "off"},
        "allow_crawlers": True,
        "allow_relay": True,
        "paths": [],
        "exempt_sites": [],
        "status": 403,
    },  # reject requests to the server's IP address / without a Host header (scanners)        # rebuild the module automatically after Apache is reinstalled/upgraded
}


def defaults():
    return copy.deepcopy(DEFAULTS)


def snap_window(w):
    try:
        w = int(w)
    except Exception:
        return 60
    return min(RATE_WINDOWS, key=lambda x: abs(x - w))


def merge(user):
    """Defaults + user settings (dict sections are merged key by key, except `sites`)."""
    cfg = defaults()
    for k, v in (user or {}).items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict) and k != "sites":
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


def migrate(cfg, user):
    """Upgrade older formats in place. Returns True if anything changed.

    v1.0 -> v1.1: the single 'cc' block and per-site 'cc_limit' become rate_rules
    (same limits; the old ban time is kept as the rule's penalty so behaviour does not change silently).
    v1.4 -> v1.5: an install that already has a DB-IP country database keeps DB-IP (new installs use user-country),
    so country rules do not change after an upgrade until the owner switches.
    """
    changed = "cc" in cfg or any("cc_limit" in sc for sc in (cfg.get("sites") or {}).values())
    if user and "geo_source" not in user:
        if os.path.exists(os.path.join(paths.STATE_DIR, "geo_version")):
            cfg["geo_source"] = "dbip"
        changed = True
    old = cfg.pop("cc", None)
    if old is not None and "rate_rules" not in (user or {}):
        base = {
            "id": "default",
            "name": "All traffic",
            "enabled": bool(old.get("enabled")),
            "site": "",
            "path": "",
            "match": "",
            "methods": [],
            "count_static": not old.get("skip_static", True),
            "limit": max(10, int(old.get("limit", 600))),
            "window": snap_window(old.get("window", 60)),
            "action": "block",
            "penalty": int(old.get("ban", 0) or 0),
            "status": int(old.get("status", 429)),
        }
        rules = [base]
        for name, sc in sorted((cfg.get("sites") or {}).items()):
            if int(sc.get("cc_limit") or 0) > 0:
                rules.append(
                    dict(
                        base,
                        id="site" + hashlib.md5(name.encode()).hexdigest()[:6],
                        name=("Site " + name)[:60],
                        site=name,
                        limit=max(10, int(sc["cc_limit"])),
                    )
                )
        cfg["rate_rules"] = rules
    for sc in (cfg.get("sites") or {}).values():
        sc.pop("cc_limit", None)
    return changed


def load(path=None):
    path = path or paths.CONFIG_FILE
    user = {}
    if os.path.exists(path):
        try:
            with open(path) as f:
                user = json.load(f) or {}
        except Exception:
            user = {}
    cfg = merge(user)
    if migrate(cfg, user) and os.path.exists(path):
        save(cfg, path)
    return cfg


def save(cfg, path=None):
    path = path or paths.CONFIG_FILE
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=1, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.rename(tmp, path)


def expire_monitors(cfg, now):
    """Switch Monitor mode to Protection where its 'monitor until' time has passed. Returns a list of what changed."""
    changed = []
    if cfg.get("mode") == "detect" and 0 < int(cfg.get("monitor_until") or 0) <= now:
        cfg["mode"], cfg["monitor_until"] = "block", 0
        changed.append("global")
    elif cfg.get("mode") != "detect" and cfg.get("monitor_until"):
        cfg["monitor_until"] = 0
    for name, sc in (cfg.get("sites") or {}).items():
        until = int(sc.get("monitor_until") or 0)
        if sc.get("mode") == "detect" and 0 < until <= now:
            sc["mode"] = "block"
            sc.pop("monitor_until", None)
            changed.append(name)
        elif sc.get("mode") != "detect" and until:
            sc.pop("monitor_until", None)
    return changed
