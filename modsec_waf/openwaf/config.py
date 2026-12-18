# SPDX-License-Identifier: Apache-2.0
"""Plugin settings: defaults, load/save and migrations of older config formats."""

from __future__ import annotations

import copy
import hashlib
import json
import logging
import os
import shutil
import time

from . import paths
from .rules import normalize_rate_rules
from .exempt import DEFAULT as DEFAULT_EXEMPT_PATHS
from .exempt import check_one as check_exempt_path
from .util import FileLock, LockTimeout, norm_path, to_int, write_json_atomic
from .validate import RATE_WINDOWS

LOG = logging.getLogger("openwaf.config")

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

# Numeric settings: (min, max, default). The panel clamps input to these and the UI reads them (get_config "limits").
LIMITS = {
    "paranoia": (1, 4, 1),
    "inbound_threshold": (1, 1000, 5),
    "outbound_threshold": (1, 1000, 4),
    "body_limit_mb": (1, 1024, 64),  # whole request body incl. file uploads; larger bodies are rejected (413)
    "body_nofiles_limit_mb": (1, 64, 1),  # request body without files (forms, JSON, XML); larger bodies are rejected (413)
    "deny_status": (400, 599, 403),
    "log_days": (1, 365, 30),
    "log_max_mb": (50, 102400, 1024),
}
MONITOR_DAYS = (0, 3, 7, 14, 30)  # "Monitor until": 0 = until changed, else switch to Protection after N days (UI too)
OLD_BODY_LIMIT_MB = 12  # default up to 1.5.1, when bodies over the limit were only partly inspected (ProcessPartial)


def clamp(key: str, value) -> int:
    """Clamp a numeric setting to LIMITS[key]; invalid input gives the default."""
    lo, hi, default = LIMITS[key]
    return to_int(value, default, lo, hi)


DEFAULTS = {
    "enabled": False,
    "mode": "detect",  # detect (monitor) | block
    "paranoia": LIMITS["paranoia"][2],
    "inbound_threshold": LIMITS["inbound_threshold"][2],
    "outbound_threshold": LIMITS["outbound_threshold"][2],
    "body_limit_mb": LIMITS["body_limit_mb"][2],
    "body_nofiles_limit_mb": LIMITS["body_nofiles_limit_mb"][2],
    "response_inspection": False,
    "deny_status": LIMITS["deny_status"][2],
    "categories": dict((c[0], c[0] != "leakage") for c in CATEGORIES),
    "ip_allow": [],
    "ip_block": [],
    "country": {"mode": "off", "list": []},
    "country_sites": {},  # per-site country settings, see countries.py
    "url_allow": [],
    "rate_rules": [DEFAULT_RATE_RULE],
    "rate_notice": [],  # rate rules the upgrade had to disable (shown on the Rate limiting page until dismissed)
    "exclusions": [],
    "access_rules": [],  # IP rules per site / path, see generator.access_rules
    "monitor_until": 0,  # global Monitor mode switches to Protection at this time (0 = never)
    "sites": {},
    "log_days": LIMITS["log_days"][2],
    "log_max_mb": LIMITS["log_max_mb"][2],  # hard cap for the attack log database
    "log_lowscore": False,
    # store country / direct-IP / Tor / VPN / datacenter denials as one row per IP + rule + site per hour with a
    # counter (statistics still count every request); off = one row per request, as before 1.7
    "log_summarize": False,
    # once a day (daily list job) ask GitHub whether a newer release exists - only a notice, nothing is installed
    "update_check": True,
    "auto_rebuild": True,  # rebuild the module automatically after Apache is reinstalled/upgraded
    "block_direct_ip": True,  # reject requests to the server's IP address / without a Host header (scanners)
    # paths that skip the country, Tor / VPN / datacenter and direct-IP rules (see exempt.py)
    "network_exempt_paths": list(DEFAULT_EXEMPT_PATHS),
    "geo_source": "user",  # country database: user (ip-location-db user-country, daily) | dbip (DB-IP Lite, monthly)
    # anonymous networks (see anon.py): per category off|monitor|block, optional exemptions, scope
    "anon": {
        "categories": {"tor": "off", "vpn": "off", "datacenter": "off"},
        "allow_crawlers": True,
        "allow_relay": True,
        "paths": [],
        "exempt_sites": [],
        "status": 403,
    },
}


LOCK_TIMEOUT = 90  # seconds the panel waits for another change / apply to finish


def lock(timeout: float = LOCK_TIMEOUT):
    """Hold this around every read-modify-write of the settings and every apply (panel, watchdog, geo/anon updates):
    `with config.lock(): cfg = config.load(); ...; config.save(cfg); engine.apply(cfg)`. Re-entrant."""
    return FileLock.get(paths.LOCK_FILE).hold(timeout)


def defaults() -> dict:
    return copy.deepcopy(DEFAULTS)


def snap_window(w) -> int:
    try:
        w = int(w)
    except (TypeError, ValueError):
        return 60
    return min(RATE_WINDOWS, key=lambda x: abs(x - w))


def merge(user: dict | None) -> dict:
    """Defaults + user settings (dict sections are merged key by key, except `sites`)."""
    cfg = defaults()
    for k, v in (user or {}).items():
        if isinstance(v, dict) and isinstance(cfg.get(k), dict) and k != "sites":
            cfg[k].update(v)
        else:
            cfg[k] = v
    return cfg


def migrate(cfg: dict, user: dict | None) -> bool:
    """Upgrade older formats in place. Returns True if anything changed.

    v1.0 -> v1.1: the single 'cc' block and per-site 'cc_limit' become rate_rules
    (same limits; the old ban time is kept as the rule's penalty so behaviour does not change silently).
    v1.4 -> v1.5: an install that already has a DB-IP country database keeps DB-IP (new installs use user-country),
    so country rules do not change after an upgrade until the owner switches.
    v1.5 -> v1.6: request bodies over the limits are rejected instead of partly inspected; an install that still has the
    old default body limit (12 MB) gets the new default, so uploads that passed before keep passing.
    v1.6.0 -> v1.6.1: the country-only country.exempt_paths become network_exempt_paths, shared by the country,
    Tor / VPN / datacenter and direct-IP rules. The direct-IP rule always exempted /.well-known/, so it is kept in the
    list when direct-IP blocking is on (otherwise IP certificates would stop renewing). Entries the panel would refuse
    now (e.g. "/", which would switch off the network and bare-IP rules site-wide) are dropped, logged and listed in
    exempt_paths_dropped (shown in the panel until the list is saved again).
    v1.7 -> v1.8: each enabled rate rule is assigned a counter store ("collection"); see the end of this function.
    """
    changed = "cc" in cfg or any("cc_limit" in sc for sc in (cfg.get("sites") or {}).values())
    old_exempt = (cfg.get("country") or {}).pop("exempt_paths", None)
    if old_exempt is not None:
        changed = True
    if user and "network_exempt_paths" not in user:
        if old_exempt is None:  # no country section saved: the old default applied
            old_exempt = list(DEFAULT_EXEMPT_PATHS)
        moved: list = []
        dropped: list = []
        for raw in old_exempt if isinstance(old_exempt, list) else []:
            p = norm_path(str(raw).strip()) if str(raw).strip() else ""
            if not p or p in moved:
                continue
            if check_exempt_path(p):
                dropped.append(str(raw))
                LOG.warning("country exempt path %r not migrated: %s", raw, check_exempt_path(p))
                continue
            moved.append(p)
        if dropped:
            cfg["exempt_paths_dropped"] = dropped
        if cfg.get("block_direct_ip", True) and "/.well-known/" not in moved and "/.well-known" not in moved:
            moved.append("/.well-known/")
        cfg["network_exempt_paths"] = moved
        changed = True
    if user and "geo_source" not in user:
        if os.path.exists(os.path.join(paths.STATE_DIR, "geo_version")):
            cfg["geo_source"] = "dbip"
        changed = True
    if user and "body_nofiles_limit_mb" not in user:
        if int(user.get("body_limit_mb", OLD_BODY_LIMIT_MB) or 0) == OLD_BODY_LIMIT_MB:
            cfg["body_limit_mb"] = LIMITS["body_limit_mb"][2]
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
    # 1.8: rate rules are spread over three counter stores (rules.RATE_COLLECTIONS); every enabled rule gets one, rules
    # beyond what fits are disabled (never dropped) and named on the Rate limiting page (rate_notice)
    if isinstance(cfg.get("rate_rules"), list):
        before = json.dumps(cfg["rate_rules"], sort_keys=True)
        notes = normalize_rate_rules(cfg["rate_rules"])
        if notes:
            for n in notes:
                LOG.warning("%s", n)
            cfg["rate_notice"] = (list(cfg.get("rate_notice") or []) + notes)[-20:]
        changed = changed or json.dumps(cfg["rate_rules"], sort_keys=True) != before
    return changed


def load(path: str | None = None) -> dict:
    path = path or paths.CONFIG_FILE
    user: dict = {}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                user = json.load(f) or {}
            if not isinstance(user, dict):
                raise ValueError("not a JSON object")
        except (OSError, ValueError) as e:
            # keep the broken file for inspection instead of silently replacing it with defaults on the next save
            bad = f"{path}.corrupt-{int(time.time())}"
            try:
                shutil.copy2(path, bad)
            except OSError:
                bad = "(copy failed)"
            LOG.error("settings file %s is unreadable (%s) - using defaults; the broken file was kept as %s", path, e, bad)
            user = {}
    cfg = merge(user)
    if migrate(cfg, user) and os.path.exists(path):
        # persist the migration once - under the settings lock (re-entrant for a caller that holds it); when someone
        # else holds it, skip: the next load migrates again
        try:
            with lock(timeout=0):
                save(cfg, path)
        except LockTimeout:
            LOG.info("settings migration not saved now (another change is in progress)")
    return cfg


def save(cfg: dict, path: str | None = None) -> None:
    """Atomic write, readable by root only (the settings include IP lists and notes)."""
    write_json_atomic(path or paths.CONFIG_FILE, cfg, mode=0o600)


def open_monitors(cfg: dict, sites: dict | None = None) -> list:
    """Where Monitor mode is on without an end date ("monitor until I change it"): "global" and / or site names.
    A site that follows the global mode is covered by "global"; sites no longer in the panel are ignored."""
    out = []
    if cfg.get("mode") == "detect" and not int(cfg.get("monitor_until") or 0):
        out.append("global")
    for name, sc in sorted((cfg.get("sites") or {}).items()):
        if sc.get("mode") == "detect" and not int(sc.get("monitor_until") or 0) and (sites is None or name in sites):
            out.append(name)
    return out


def expire_monitors(cfg: dict, now: int) -> list:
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
