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


def read_log(path: str, since: int, until: int, cap: int = MAX_READ) -> tuple:
    """Parsed requests of one access log within [since, until): ([(ts, ip, method, uri, status)], info).

    Opened like every file root reads from a directory the web server user owns: no symlinks, no hard links, regular
    files only. Only the newest `cap` bytes are read; info says which period the lines really cover."""
    info: dict = {"file": path, "lines": 0, "first": None, "last": None, "truncated": False, "error": ""}
    rows: list = []
    try:
        fd = open_nofollow(path, os.O_RDONLY)
    except OSError as e:
        info["error"] = f"not readable ({e.strerror or e})" if os.path.lexists(path) else "no log file"
        return rows, info
    first: int | None = None
    last: int | None = None
    clock = _Clock()
    with os.fdopen(fd, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size > cap:
            f.seek(size - cap)
            f.readline()  # skip the partial first line
            info["truncated"] = True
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
                rows.append((ts, m.group(1), m.group(3), m.group(4), int(m.group(5))))
    info.update(lines=len(rows), first=first, last=last)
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


def before_lists(cfg: dict, site: str, ip: str, method: str, uri: str) -> str:
    """Why a request never reaches the country / network rules ("" = it does): allow list, access rules, URL
    allowlist, site Off, IP block list. Direct IP is handled by the caller (it needs the Host)."""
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


def anon_denies(cfg: dict, site: str, ip: str, uri: str) -> str:
    """The Tor / VPN / datacenter category that would DENY this request under cfg["anon"], or ""."""
    a = cfg.get("anon") or {}
    cats = a.get("categories") or {}
    blocking = [c for c in anon.CATEGORIES if cats.get(c) == "block"]
    if not blocking or (site and site in (a.get("exempt_sites") or [])):
        return ""
    if a.get("paths") and not any(_path_match("prefix", p, uri.split("?", 1)[0], enforce=True) for p in a["paths"]):
        return ""
    for key, flag in (("crawlers", "allow_crawlers"), ("relay", "allow_relay")):
        lst = network_list(key) if a.get(flag, True) else None
        if lst is not None and ip in lst:
            return ""
    for c in blocking:  # rules run in this order; a Monitor category only logs, so the first BLOCK match denies
        lst = network_list(c)
        if lst is not None and ip in lst:
            return {"tor": "Tor", "vpn": "VPN", "datacenter": "Datacenter"}[c]
    return ""


def loopback(ip: str) -> bool:
    return ip in ("127.0.0.1", "::1")


# ------------------------------------------------------------------ the preview
def _since(days: int, now: int) -> int:
    return now - max(1, min(MAX_DAYS, int(days))) * 86400


class _Acc:
    """Collects the requests a proposal would block."""

    def __init__(self):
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
        if status == 403:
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


def _traffic(rows_by_site: dict) -> dict:
    """{ip: {"ok": successful requests, "all": requests, "paths": distinct successful paths}} over all read logs."""
    t: dict = {}
    seen: dict = {}
    for rows in rows_by_site.values():
        for _ts, ip, _m, uri, status in rows:
            x = t.setdefault(ip, {"ok": 0, "all": 0, "paths": 0})
            x["all"] += 1
            if 200 <= status < 400:
                x["ok"] += 1
                s = seen.setdefault(ip, set())
                if len(s) < 1000:
                    s.add(uri.split("?", 1)[0])
    for ip, s in seen.items():
        t[ip]["paths"] = len(s)
    return t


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
                "text": "These clients had mostly normal, successful traffic and would be blocked - likely real users "
                "(e.g. staff on a VPN or a cloud desktop). Add them to the allow list or an access rule first.",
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


def _read_all(sites: dict, since: int, now: int, only: str | None = None) -> tuple:
    rows_by_site: dict = {}
    sources = []
    for name, log in site_logs(sites):
        if only is not None and name != only:
            continue
        rows, info = read_log(log, since, now)
        info["site"] = name or "(default vhost: bare IP / other hosts)"
        rows_by_site[name] = rows
        sources.append(info)
    return rows_by_site, sources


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
    rows_by_site: dict | None = None,
    sources: list | None = None,
) -> dict:
    """kind = "country" (proposal: {"mode", "list"} for the global rule), "anon" (proposal: the cfg["anon"] that would
    be saved) or "direct_ip" (direct-IP blocking switched on). Counts the requests in the access logs of the period
    that the proposal would deny and that the current settings let through to it."""
    now = now or int(time.time())
    since = _since(days, now)
    if rows_by_site is None:
        rows_by_site, sources = _read_all(sites, since, now)
    new = dict(cfg)
    if kind == "country":
        new["country"] = {"mode": proposal.get("mode", "off"), "list": list(proposal.get("list") or [])}
    elif kind == "anon":
        new["anon"] = dict(cfg.get("anon") or {}, **proposal)
    elif kind == "direct_ip":
        new["block_direct_ip"] = True
    acc = _Acc()
    cc_cache: dict = {}

    def cc(ip):
        if ip not in cc_cache:
            cc_cache[ip] = lookup_cc(ip) or ""
        return cc_cache[ip]

    for site, rows in rows_by_site.items():
        # per request shape: (ip, method, uri, status) -> count (the same request repeats a lot)
        shapes = Counter((ip, m, uri, st) for _ts, ip, m, uri, st in rows)
        for (ip, method, uri, status), n in shapes.items():
            if loopback(ip) and not site:
                continue  # the server itself (direct-IP rule skips it; panel / cron checks)
            if before_lists(new, site, ip, method, uri):
                continue
            exempt_req = exempt_request(new, method, uri)
            bare = not site
            if kind == "direct_ip":
                if bare and not cfg.get("block_direct_ip", True) and not exempt_req and not loopback(ip):
                    acc.add("Direct IP access", site, ip, method, uri, status, n)
                continue
            if bare and cfg.get("block_direct_ip", True) and not exempt_req and not loopback(ip):
                continue  # already denied by direct-IP blocking (runs before country / network rules)
            if exempt_req:
                continue
            if kind == "country":
                e = (
                    countries.effective(new, site)
                    if site
                    else {"mode": new["country"]["mode"], "list": sorted(new["country"]["list"])}
                )
                old = countries.effective(cfg, site) if site else dict(zip(("mode", "list"), countries.global_rule(cfg)))
                c = cc(ip)
                if country_denies(e["mode"], e["list"], c) and not country_denies(old["mode"], old["list"], c):
                    acc.add("Country " + (c or "unknown"), site, ip, method, uri, status, n)
                continue
            # anon: a country rule that already denies runs first
            cur = countries.effective(cfg, site) if site else dict(zip(("mode", "list"), countries.global_rule(cfg)))
            if country_denies(cur["mode"], cur["list"], cc(ip)):
                continue
            what = anon_denies(new, site, ip, uri)
            if what and not anon_denies(cfg, site, ip, uri):
                acc.add(what, site, ip, method, uri, status, n)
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
    users = _likely_users(acc, _traffic(rows_by_site))
    return _result(kind, title, days, since, now, acc, cc, sources or [], notes, users)


def preview_crs(
    cfg: dict,
    sites: dict,
    site: str,
    days: int,
    lookup_cc,
    now: int | None = None,
    db_path: str | None = None,
    rows_by_site: dict | None = None,
    sources: list | None = None,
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
    acc = _Acc()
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
    if rows_by_site is None:
        rows_by_site, sources = _read_all(sites, since, now, only=site if site else None)
    users = _likely_users(acc, _traffic(rows_by_site), subtract=events)
    notes = [
        "From the attack log: requests stored as 'Let through' in this period were over the anomaly threshold - "
        "Protection mode would block them (HTTP {}).".format(int(cfg.get("deny_status", 403))),
        "Likely users: from the access logs, without the requests that were let through.",
    ]
    if not site:
        notes.append("Sites with their own mode (Sites page) are not changed by the global mode and not counted.")
    title = "Protection mode" + (" for " + site if site else " (global)")
    return _result("crs", title, days, since, now, acc, lookup_cc, sources or [], notes, users)
