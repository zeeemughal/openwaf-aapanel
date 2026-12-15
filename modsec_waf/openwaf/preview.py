# SPDX-License-Identifier: Apache-2.0
"""Preview before switching to Block: what a stricter setting would have blocked in the last days.

Two data sources, because the attack log alone cannot answer it:
  * OWASP rules (global or per-site Monitor -> Protection): the attack log. In Monitor mode every request over the
    threshold is stored as "let through" - exactly what Protection would block.
  * Country rule, Tor / VPN / datacenter = Block, direct-IP blocking: these rules log only what they matched while they
    were on, so a category that was never in Monitor has no events. The preview reads the sites' access logs
    (/www/wwwlogs, aaPanel's "combined" / "common" formats) for the period and checks every client IP against the
    proposed rule: the country database, the downloaded network lists, the bare-IP rule.

evaluate() mirrors the order of the generated rules (generator.generate): global allow list, access rules, direct IP,
URL allowlist, sites switched off, IP block list, country, Tor / VPN / datacenter, with the exempt paths
(exempt.applies) and the network exemptions (crawlers, iCloud Private Relay, exempt sites, path scope). It is an
estimate: an access log has no request headers or bodies (a GET / HEAD is taken to have no body), the default
vhost's log ("common" format) has no Host (every request there is counted as a bare-IP request), and only the newest
MAX_READ bytes of each log are read - the result says which period it really covers.

Warnings: Let's Encrypt / validation paths that would be blocked, clients that had normal traffic (likely real users,
e.g. staff on a VPN), admin / login paths.
"""

from __future__ import annotations

import bisect
import contextlib
import fcntl
import ipaddress
import os
import re
import time
from collections import Counter
from contextlib import closing
from datetime import datetime

from . import anon, collector, countries, exempt, paths
from .util import norm_path, open_nofollow

MAX_READ = 64 * 1024 * 1024  # newest bytes read per access log
MAX_TOTAL = 128 * 1024 * 1024  # ... and over all logs of one preview (memory: the panel process does the work)
MAX_URI = 500  # characters of a request target kept for matching and display
MAX_DAYS = 30
DAYS = (1, 3, 7, 14, 30)
TOP = 15
# "common" and "combined" (combined adds referer + user agent): %h %l %u %t "%r" %>s %b
LINE_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]{20,40})\] "([A-Z]{1,12}) (\S{1,4000})(?: [^"]*)?" (\d{3}) ')
CUSTOMLOG_RE = re.compile(r'^\s*CustomLog\s+"?(/[^"\s]+)"?', re.M)
ADMIN_RX = re.compile(
    r"^/(?:wp-admin|wp-login\.php|xmlrpc\.php|admin|administrator|user/login|login|signin|sign-in|auth|panel|"
    r"backend|manager|phpmyadmin)(?:[/._?-]|$)",
    re.I,
)
VALIDATION_PREFIXES = ("/.well-known/acme-challenge/", "/.well-known/pki-validation/")
LIKELY_USER_OK = 5  # successful requests (2xx / 3xx) ...
LIKELY_USER_SHARE = 0.5  # ... and at least this share of the client's requests


class Busy(Exception):
    """Another preview is running (one at a time: each can read up to MAX_TOTAL bytes in the panel process)."""


@contextlib.contextmanager
def single_flight():
    os.makedirs(paths.STATE_DIR, exist_ok=True)
    fd = os.open(os.path.join(paths.STATE_DIR, "preview.lock"), os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Busy() from None
        yield
    finally:
        os.close(fd)  # releases the lock


# ------------------------------------------------------------------ access logs
def site_logs(sites: dict, vhost_dir: str | None = None, default_log: str | None = None) -> list:
    """[(site name or "" for the default vhost, access log path)] from aaPanel's vhost files (CustomLog), with the
    usual /www/wwwlogs/<site>-access_log as fallback. Piped logs are skipped."""
    vhost_dir = vhost_dir or paths.VHOST_DIR
    out = []
    for name in sorted(sites):
        log = os.path.join(paths.WWWLOGS, name + "-access_log")
        try:
            with open(os.path.join(vhost_dir, name + ".conf"), encoding="utf-8", errors="replace") as f:
                m = CUSTOMLOG_RE.search(f.read())
            if m:
                log = m.group(1)
        except OSError:
            pass
        out.append((name, log))
    out.append(("", default_log or os.path.join(paths.WWWLOGS, "access_log")))
    return out


class _Clock:
    """Apache %t -> epoch seconds, parsed once per minute of log time (lines come in time order)."""

    def __init__(self):
        self.cache: dict = {}

    def __call__(self, t: str) -> int | None:
        key = t[:17] + t[20:]  # without the seconds: "15/Dec/2026:14:07 +0000"
        base = self.cache.get(key)
        if base is None:
            try:
                base = int(datetime.strptime(t[:17] + ":00" + t[20:], "%d/%b/%Y:%H:%M:%S %z").timestamp())
            except ValueError:
                return None
            if len(self.cache) > 100000:
                self.cache.clear()
            self.cache[key] = base
        try:
            return base + int(t[18:20])
        except ValueError:
            return None


def iter_log(path: str, since: int, until: int, info: dict, cap: int = MAX_READ):
    """Yield the parsed requests (ts, ip, method, uri, status) of one access log within [since, until).

    Opened like every file root reads from a directory the web server user owns: no symlinks, no hard links, regular
    files only. Only the newest `cap` bytes are read; `info` (filled in) says which period the lines really cover and
    how many bytes were read."""
    info.update(file=path, lines=0, first=None, last=None, truncated=False, error="", bytes=0)
    try:
        fd = open_nofollow(path, os.O_RDONLY)
    except OSError as e:
        info["error"] = f"not readable ({e.strerror or e})" if os.path.lexists(path) else "no log file"
        return
    clock = _Clock()
    first: int | None = None
    last: int | None = None
    n = 0
    with os.fdopen(fd, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size > cap:
            f.seek(size - cap)
            f.readline()  # skip the partial first line
            info["truncated"] = True
        info["bytes"] = min(size, cap)
        for raw in f:
            m = LINE_RE.match(raw.decode("utf-8", "replace"))
            if not m:
                continue
            ts = clock(m.group(2))
            if ts is None:
                continue
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
            if since <= ts < until:
                n += 1
                yield ts, m.group(1), m.group(3), m.group(4)[:MAX_URI], int(m.group(5))
    info.update(lines=n, first=first, last=last)


def read_log(path: str, since: int, until: int, cap: int = MAX_READ) -> tuple:
    """([(ts, ip, method, uri, status)], info) - iter_log as a list (tests, small logs)."""
    info: dict = {}
    rows = list(iter_log(path, since, until, info, cap))
    return rows, info


# ------------------------------------------------------------------ IP lists
class IpRanges:
    """Lookup over a list of IPs / CIDRs (one per line) with bisect; Python 3.8 compatible."""

    def __init__(self, entries):
        spans: dict = {4: [], 6: []}
        for e in entries:
            e = e.strip()
            if not e or e.startswith("#"):
                continue
            try:
                n = ipaddress.ip_network(e, strict=False)
            except ValueError:
                continue
            spans[n.version].append((int(n.network_address), int(n.broadcast_address)))
        self.starts: dict = {}
        self.ends: dict = {}
        for v, sp in spans.items():
            sp.sort()
            merged: list = []
            for a, b in sp:
                if merged and a <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], b)
                else:
                    merged.append([a, b])
            self.starts[v] = [a for a, _ in merged]
            self.ends[v] = [b for _, b in merged]
        self.size = sum(len(x) for x in self.starts.values())

    def __contains__(self, ip) -> bool:
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        x = int(a)
        starts = self.starts.get(a.version) or []
        i = bisect.bisect_right(starts, x) - 1
        return i >= 0 and x <= self.ends[a.version][i]


_list_cache: dict = {}


def network_list(name: str) -> IpRanges | None:
    """The downloaded Tor / VPN / datacenter / crawler / relay list (cached until the file changes), or None."""
    p = anon.path(name)
    try:
        st = os.stat(p)
    except OSError:
        return None
    key = (st.st_ino, st.st_mtime, st.st_size)
    hit = _list_cache.get(name)
    if hit and hit[0] == key:
        return hit[1]
    with open(p) as f:
        r = IpRanges(f)
    _list_cache[name] = (key, r)
    return r


_small_cache: dict = {}


def _ip_in(ips: list, ip: str) -> bool:
    """IP in one of the plugin's own lists (allow / block / access rules), built once per list."""
    if not ips:
        return False
    key = tuple(ips)
    r = _small_cache.get(key)
    if r is None:
        if len(_small_cache) > 200:
            _small_cache.clear()
        r = _small_cache[key] = IpRanges(ips)
    return ip in r


# ------------------------------------------------------------------ rule order (mirrors generator.generate)
def _path_match(match: str | None, rule_path: str, req_path: str, enforce: bool = False) -> bool:
    """generator.url_op in Python: decoded + normalised path; enforce rules (deny / scope) ignore case."""
    p = norm_path(req_path)
    if match == "regex":
        try:
            return re.search(rule_path, p) is not None
        except re.error:
            return False
    want = norm_path(rule_path)
    if enforce:
        p, want = p.lower(), want.lower()
    return p == want if match == "exact" else p.startswith(want)


def before_lists(cfg: dict, site: str, ip: str, method: str, uri: str, stage: str = "lists") -> str:
    """Why a request never reaches the country / network rules ("" = it does): allow list, access rules, URL
    allowlist, site Off, IP block list. Direct IP is handled by the caller (it needs the Host). stage="direct_ip":
    only what runs before direct-IP blocking (allow list, access rules - the URL allowlist comes after it)."""
    path = uri.split("?", 1)[0]
    if _ip_in([x["ip"] for x in cfg.get("ip_allow") or []], ip):
        return "allow list"
    rules = [r for r in cfg.get("access_rules") or [] if r.get("enabled") and r.get("ips")]
    for r in sorted(rules, key=lambda r: {"block": 0, "only": 1, "trust": 2}.get(r.get("action"), 9)):
        if r.get("site") and r["site"] != site:
            continue
        if r.get("path") and not _path_match(r.get("match"), r["path"], path, enforce=True):
            continue
        inside = _ip_in(r["ips"], ip)
        if r["action"] == "trust" and inside:
            return "access rule (trusted)"
        if (r["action"] == "block" and inside) or (r["action"] == "only" and not inside):
            return "already denied (access rule)"
    if stage == "direct_ip":
        return ""
    for u in cfg.get("url_allow") or []:
        if (not u.get("site") or u["site"] == site) and _path_match(u.get("match"), u["url"], path):
            return "URL allowlist"
    if site and ((cfg.get("sites") or {}).get(site) or {}).get("mode") == "off":
        return "site switched off"
    if _ip_in([x["ip"] for x in cfg.get("ip_block") or []], ip):
        return "already denied (IP block list)"
    return ""


def exempt_request(cfg: dict, method: str, uri: str) -> bool:
    """The shared exempt paths (Settings): plain GET / HEAD of an exempt path. Logs have no headers: no body assumed."""
    return exempt.applies(cfg.get("network_exempt_paths"), method, uri)


def country_denies(mode: str, codes: list, cc: str) -> bool:
    if mode == "block":
        return cc in codes
    if mode == "allow":
        return cc != "LAN" and cc not in codes  # unknown addresses are not in the allowed lists either
    return False


class AnonCheck:
    """anon_denies for one cfg["anon"]: the lists are resolved once and each client IP is looked up once."""

    NAMES = {"tor": "Tor", "vpn": "VPN", "datacenter": "Datacenter"}

    def __init__(self, cfg: dict):
        a = cfg.get("anon") or {}
        cats = a.get("categories") or {}
        self.blocking = [c for c in anon.CATEGORIES if cats.get(c) == "block"]
        self.exempt_sites = set(a.get("exempt_sites") or [])
        self.scope = [norm_path(p).lower() for p in a.get("paths") or []]
        self.allow = [
            x
            for x in (network_list(k) for k, f in (("crawlers", "allow_crawlers"), ("relay", "allow_relay")) if a.get(f, True))
            if x is not None
        ]
        self.lists = [(c, network_list(c)) for c in self.blocking]
        self.memo: dict = {}

    def ip_category(self, ip: str) -> str:
        if ip not in self.memo:
            r = ""
            if not any(ip in x for x in self.allow):
                # rules run in this order; a Monitor category only logs, so the first BLOCK match denies
                r = next((self.NAMES[c] for c, lst in self.lists if lst is not None and ip in lst), "")
            self.memo[ip] = r
        return str(self.memo[ip])

    def __call__(self, site: str, ip: str, path: str) -> str:
        if not self.blocking or (site and site in self.exempt_sites):
            return ""
        if self.scope:
            p = norm_path(path).lower()
            if not any(p.startswith(x) for x in self.scope):
                return ""
        return self.ip_category(ip)


def anon_denies(cfg: dict, site: str, ip: str, uri: str) -> str:
    """The Tor / VPN / datacenter category that would DENY this request under cfg["anon"], or ""."""
    return AnonCheck(cfg)(site, ip, uri.split("?", 1)[0])


def loopback(ip: str) -> bool:
    return ip in ("127.0.0.1", "::1")


# ------------------------------------------------------------------ the preview
def _since(days: int, now: int) -> int:
    return now - max(1, min(MAX_DAYS, int(days))) * 86400


class _Acc:
    """Collects the requests a proposal would block."""

    def __init__(self, deny: int = 403):
        self.deny = deny
        self.requests = 0
        self.by: Counter = Counter()
        self.ips: Counter = Counter()
        self.paths: Counter = Counter()
        self.sites: Counter = Counter()
        self.validation: Counter = Counter()
        self.admin: Counter = Counter()
        self.already = 0

    def add(self, key: str, site: str, ip: str, method: str, uri: str, status: int, n: int = 1):
        path = uri.split("?", 1)[0]
        self.requests += n
        self.by[key] += n
        self.ips[ip] += n
        self.paths[(site or "(bare IP / other host)") + " " + path[:200]] += n
        self.sites[site or "(bare IP / other host)"] += n
        if status == self.deny:
            self.already += n
        p = norm_path(path)
        if p.startswith(VALIDATION_PREFIXES):
            self.validation[ip] += n
        if ADMIN_RX.match(p):
            self.admin[ip] += n


def _likely_users(acc: _Acc, traffic: dict, subtract: Counter | None = None) -> list:
    """Clients that would be blocked although their earlier traffic looks normal (mostly successful requests)."""
    out = []
    for ip in acc.ips:
        t = traffic.get(ip)
        if not t:
            continue
        ok = t["ok"] - (subtract or Counter()).get(ip, 0)
        if ok >= LIKELY_USER_OK and ok >= LIKELY_USER_SHARE * t["all"]:
            out.append({"ip": ip, "ok": ok, "requests": t["all"], "paths": t["paths"]})
    out.sort(key=lambda x: -x["ok"])
    return out[:TOP]


class Logs:
    """The access logs of the period, aggregated while reading (a large log is never held in memory line by line):
    shapes[site] = Counter((ip, method, path, has query string, status)) and per-client traffic
    {ip: [successful, all, {paths}]}. Only what the rules look at is kept: the presence of a query string, the method
    as GET / HEAD or "other", the status as the deny status or 200 - so similar requests share one entry."""

    PATHS_PER_IP = 20  # distinct successful paths counted per client (only "how many" is shown)
    MAX_SHAPES = 200000  # distinct (client, path, ...) entries over all logs: bounds memory whatever the logs hold
    MAX_IPS = 100000  # clients whose traffic is tracked for the "likely real users" warning

    def __init__(self, deny: int = 403):
        self.deny = deny
        self.shapes: dict = {}
        self.traffic: dict = {}
        self.sources: list = []
        self.strings: dict = {}
        self.n_shapes = 0
        self.dropped = 0  # requests not evaluated because MAX_SHAPES was reached

    def add(self, site: str, rows) -> None:
        shapes = self.shapes.setdefault(site, Counter())
        traffic = self.traffic
        strings, deny = self.strings, self.deny
        for _ts, ip, method, uri, status in rows:
            path, q, _ = uri.partition("?")
            key = (ip, method if method in exempt.METHODS else "OTHER", path, bool(q), deny if status == deny else 200)
            if key in shapes:
                shapes[key] += 1
            elif self.n_shapes < self.MAX_SHAPES:
                # one copy of every IP / path string, however often it repeats
                key = (strings.setdefault(ip, ip), key[1], strings.setdefault(path, path), key[3], key[4])
                shapes[key] = 1
                self.n_shapes += 1
            else:
                self.dropped += 1
            t = traffic.get(ip)
            if t is None:
                if len(traffic) >= self.MAX_IPS:
                    continue
                t = traffic[ip] = [0, 0, set()]
            t[1] += 1
            if 200 <= status < 400:
                t[0] += 1
                if len(t[2]) < self.PATHS_PER_IP:
                    t[2].add(path)

    def users(self) -> dict:
        return {ip: {"ok": t[0], "all": t[1], "paths": len(t[2])} for ip, t in self.traffic.items()}

    @classmethod
    def read(cls, sites: dict, since: int, now: int, only: str | None = None, budget: int = MAX_TOTAL, deny: int = 403) -> Logs:
        logs = cls(deny)
        for name, path in site_logs(sites):
            if only is not None and name != only:
                continue
            info: dict = {}
            if budget <= 0:
                info.update(file=path, lines=0, first=None, last=None, truncated=True, error="not read (size budget)")
            else:
                logs.add(name, iter_log(path, since, now, info, cap=min(MAX_READ, budget)))
                budget -= info.get("bytes") or 0
            info["site"] = name or "(default vhost: bare IP / other hosts)"
            logs.sources.append(info)
        logs.strings = {}  # only needed while reading
        return logs


def _result(
    kind: str, title: str, days: int, since: int, now: int, acc: _Acc, lookup_cc, sources: list, notes: list, users: list
) -> dict:
    warnings = []
    if acc.validation:
        warnings.append(
            {
                "kind": "validation",
                "text": "Certificate validation requests (Let's Encrypt /.well-known/acme-challenge/ or pki-validation) "
                "would be blocked: renewals would fail. Add /.well-known/ to the exempt paths (Settings).",
                "items": [{"ip": ip, "count": n} for ip, n in acc.validation.most_common(TOP)],
            }
        )
    if users:
        warnings.append(
            {
                "kind": "users",
                "text": "These clients had mostly normal, successful traffic and would be blocked - possibly real users "
                "(e.g. staff on a VPN or a cloud desktop). Check who they are before you allow them (an attacker "
                "can produce successful requests too); allow known ones with an access rule or the allow list.",
                "items": users,
            }
        )
    if acc.admin:
        warnings.append(
            {
                "kind": "admin",
                "text": "Admin / login paths would be blocked for these clients - check that none of them is you.",
                "items": [{"ip": ip, "count": n} for ip, n in acc.admin.most_common(TOP)],
            }
        )
    covered = [s for s in sources if s.get("first") is not None]
    return {
        "kind": kind,
        "title": title,
        "days": days,
        "since": since,
        "until": now,
        "covered_from": min([max(s["first"], since) for s in covered], default=None),
        "requests": acc.requests,
        "ips": len(acc.ips),
        "already_denied": acc.already,
        "by": [{"key": k, "count": n} for k, n in acc.by.most_common(TOP)],
        "top_ips": [{"ip": ip, "country": lookup_cc(ip), "count": n} for ip, n in acc.ips.most_common(TOP)],
        "top_paths": [{"path": p, "count": n} for p, n in acc.paths.most_common(TOP)],
        "sites": [{"site": s, "count": n} for s, n in acc.sites.most_common(TOP)],
        "warnings": warnings,
        "sources": sources,
        "notes": notes,
    }


def _dropped_note(logs: Logs) -> str:
    return (
        f"{logs.dropped:,} requests were not evaluated: the logs hold more than {Logs.MAX_SHAPES:,} different "
        "requests (client, path, method, status), the most this preview keeps in memory. The numbers are a lower bound."
    )


LOG_NOTES = [
    "Estimated from the access logs: they have no request headers or bodies, so exempt paths are assumed to get plain "
    "GET / HEAD requests without a body.",
    "The default vhost's log has no Host name: all of its requests are treated as bare-IP requests.",
]


def preview_lists(
    kind: str,
    cfg: dict,
    proposal: dict,
    sites: dict,
    days: int,
    lookup_cc,
    now: int | None = None,
    logs: Logs | None = None,
) -> dict:
    """kind = "country" (proposal: {"mode", "list"} for the global rule), "anon" (proposal: the cfg["anon"] that would
    be saved) or "direct_ip" (direct-IP blocking switched on). Counts the requests in the access logs of the period
    that the proposal would deny and that the current settings let through to it."""
    now = now or int(time.time())
    since = _since(days, now)
    if logs is None:
        logs = Logs.read(sites, since, now, deny=int(cfg.get("deny_status", 403)))
    new = dict(cfg)
    if kind == "country":
        new["country"] = {"mode": proposal.get("mode", "off"), "list": list(proposal.get("list") or [])}
    elif kind == "anon":
        new["anon"] = dict(cfg.get("anon") or {}, **proposal)
    elif kind == "direct_ip":
        new["block_direct_ip"] = True
    acc = _Acc(int(cfg.get("deny_status", 403)))
    cc_cache: dict = {}

    def cc(ip):
        if ip not in cc_cache:
            cc_cache[ip] = lookup_cc(ip) or ""
        return cc_cache[ip]

    deny = int(cfg.get("deny_status", 403))
    check_new, check_old = AnonCheck(new), AnonCheck(cfg)

    def global_rule(c):
        mode, codes = countries.global_rule(c)
        return {"mode": mode, "list": codes}

    for site, shapes in logs.shapes.items():
        # site-level decisions once per site
        rule_new = countries.effective(new, site) if site else global_rule(new)
        rule_old = countries.effective(cfg, site) if site else global_rule(cfg)
        for (ip, method, path, query, status), n in shapes.items():
            if loopback(ip) and not site:
                continue  # the server itself (direct-IP rule skips it; panel / cron checks)
            if before_lists(new, site, ip, method, path, "direct_ip" if kind == "direct_ip" else "lists"):
                continue
            exempt_req = exempt_request(new, method, path + ("?" if query else ""))
            bare = not site
            if kind == "direct_ip":
                if bare and not cfg.get("block_direct_ip", True) and not exempt_req and not loopback(ip):
                    acc.add("Direct IP access", site, ip, method, path, status, n)
                continue
            if bare and cfg.get("block_direct_ip", True) and not exempt_req and not loopback(ip) and status == deny:
                # denied by direct-IP blocking already (it runs before the country / network rules). The default site
                # also gets names that are not a panel site; those were answered normally and are counted.
                continue
            if exempt_req:
                continue
            if kind == "country":
                c = cc(ip)
                if country_denies(rule_new["mode"], rule_new["list"], c) and not country_denies(
                    rule_old["mode"], rule_old["list"], c
                ):
                    acc.add("Country " + (c or "unknown"), site, ip, method, path, status, n)
                continue
            # anon: a country rule that already denies runs first
            if rule_old["mode"] != "off" and country_denies(rule_old["mode"], rule_old["list"], cc(ip)):
                continue
            what = check_new(site, ip, path)
            if what and not check_old(site, ip, path):
                acc.add(what, site, ip, method, path, status, n)
    title = {
        "country": "Country rule",
        "anon": "VPN & Datacenter = Block",
        "direct_ip": "Block direct IP access",
    }.get(kind, kind)
    notes = list(LOG_NOTES)
    if kind == "anon":
        missing = [c for c in anon.CATEGORIES if (proposal.get("categories") or {}).get(c) == "block" and not network_list(c)]
        if missing:
            notes.append("Lists not downloaded: " + ", ".join(missing) + " (not counted).")
    if logs.dropped:
        notes.append(_dropped_note(logs))
    users = _likely_users(acc, logs.users())
    return _result(kind, title, days, since, now, acc, cc, logs.sources, notes, users)


def preview_crs(
    cfg: dict,
    sites: dict,
    site: str,
    days: int,
    lookup_cc,
    now: int | None = None,
    db_path: str | None = None,
    logs: Logs | None = None,
) -> dict:
    """Monitor -> Protection for the OWASP rules, globally (site "") or for one site: the events stored as "let
    through" in the period (they were over the threshold) are what Protection would block. Sites with their own
    mode are not affected by the global switch; Off sites never."""
    now = now or int(time.time())
    since = _since(days, now)
    if site:
        hosts = list((sites.get(site) or {}).get("domains") or [site.lower()])
        scope = [site]
    else:
        scope = [n for n in sites if ((cfg.get("sites") or {}).get(n) or {}).get("mode", "inherit") == "inherit"]
    own: list = []
    if not site:
        own = [d for n in sites if n not in scope for d in sites[n].get("domains") or []]
    host_site = {d: n for n, s in sites.items() for d in s.get("domains") or []}
    acc = _Acc(int(cfg.get("deny_status", 403)))
    events: Counter = Counter()
    with closing(collector.open_db(db_path)) as db:
        if site:
            q = (
                f"SELECT site, ip, method, uri, status, category, rule_id, hits FROM events WHERE ts>=? AND ts<? "
                f"AND action='monitored' AND site IN ({','.join('?' * len(hosts))})"
            )
            rows = db.execute(q, (since, now, *hosts)).fetchall()
        else:
            rows = [
                r
                for r in db.execute(
                    "SELECT site, ip, method, uri, status, category, rule_id, hits FROM events WHERE ts>=? AND ts<? "
                    "AND action='monitored'",
                    (since, now),
                )
                if r[0] not in own
            ]
    for host, ip, method, uri, status, cat, rid, hits in rows:
        if not rid or rid.startswith("41"):
            continue  # plugin rules enforce in Monitor mode too: nothing changes for them
        acc.add(f"{cat} ({rid})" if cat else rid, host_site.get(host, host), ip, method or "", uri or "", status or 0, hits or 1)
        events[ip] += hits or 1
    if logs is None:
        logs = Logs.read(sites, since, now, only=site if site else None, deny=int(cfg.get("deny_status", 403)))
    users = _likely_users(acc, logs.users(), subtract=events)
    notes = [
        "From the attack log: requests stored as 'Let through' in this period were over the anomaly threshold - "
        "Protection mode would block them (HTTP {}).".format(int(cfg.get("deny_status", 403))),
        "Likely users: from the access logs, without the requests that were let through.",
    ]
    if not site:
        notes.append("Sites with their own mode (Sites page) are not changed by the global mode and not counted.")
    title = "Protection mode" + (" for " + site if site else " (global)")
    return _result("crs", title, days, since, now, acc, lookup_cc, logs.sources, notes, users)
