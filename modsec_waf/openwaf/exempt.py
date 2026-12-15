# SPDX-License-Identifier: Apache-2.0
"""Paths that skip the country, Tor / VPN / datacenter and direct-IP (bare IP) rules: cfg["network_exempt_paths"].

One list for all three rule families (Let's Encrypt and other domain validators connect from datacenters in many
countries, and to the bare IP for IP certificates). The skip jumps only those rule blocks: the IP block list, access
rules, URL rules, rate limits and the OWASP rules still apply on these paths.

Matching (rx, covers) is the same as every other plugin path match: the request path is URL-decoded and normalised
first (t:urlDecodeUni,t:normalizePath), and the comparison is case-sensitive (an exemption is never widened by case).
An entry ending in "/" covers everything below it; any other entry covers that path and everything below it as a
whole segment ("/.well-known" covers /.well-known and /.well-known/x, never /.well-knownx). A path with a backslash
(also %5c) or a ";" is never exempt: normalizePath does not treat them as separators, but some back ends do (fail
closed).

Only requests that look like a validation fetch are exempt: GET or HEAD, no query string (not even a bare "?") and
no request body (no Transfer-Encoding, Content-Length absent or 0). Anything else on an exempt path - a POST, or
?rest_route=... that a front controller would route into the application - is checked like any other path.
"""

from __future__ import annotations

import re

from . import countries
from .util import norm_path, rx_escape
from .validate import PATH_SAFE_RE

DEFAULT = ["/.well-known/"]  # HTTP-01 (acme-challenge), pki-validation (DCV), security.txt, ...
MAX = 20
ACME_SAMPLE = "/.well-known/acme-challenge/token"  # what a Let's Encrypt HTTP-01 validator requests
ACME_PREFIX = "/.well-known/acme-challenge/"
METHODS = ("GET", "HEAD")


def entry_rx(path: str) -> str:
    n = norm_path(path)
    return rx_escape(n) if n.endswith("/") else rx_escape(n) + "(?:/|$)"


def rx(paths: list | None) -> str | None:
    """Anchored regex over the normalised request path (REQUEST_FILENAME after PATH_TF), or None for no entries.
    No backslash or ";" anywhere in the path (ModSecurity's PCRE runs with DOTALL, so "." also spans newlines)."""
    parts = [entry_rx(p) for p in paths or [] if p and not check_one(p)]  # never "/" etc. from a hand-edited file
    return "^(?!.*[\\\\;])(?:" + "|".join(parts) + ")" if parts else None


def covers(paths: list | None, request_path: str) -> bool:
    """Does the path of a request (raw, as sent; no query string) match an exempt path? Mirrors the generated regex."""
    r = rx(paths)
    return bool(r and re.match(r, norm_path(request_path), re.DOTALL))


def applies(paths: list | None, method: str, uri: str, headers: dict | None = None) -> bool:
    """Would this request skip the rules? Mirrors the generated rules: exempt path, GET/HEAD, no "?" in the request
    target, no Transfer-Encoding, Content-Length absent or 0."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if method not in METHODS or "?" in uri or "transfer-encoding" in h:
        return False
    if h.get("content-length", "").strip("0") != "":
        return False
    return covers(paths, uri)


def check_one(p: str) -> str | None:
    """Error for one entry, or None if it can be used."""
    if not PATH_SAFE_RE.match(p):
        return f"Invalid path: {p} (it must start with / and contain only URL-safe characters)"
    if ";" in p:
        return f"Invalid path: {p} (no ;)"
    if norm_path(p) != p:
        return f"Invalid path: {p} (write it plainly: no %-encoding, +, //, /./ or /../)"
    if p == "/":
        return "/ would exempt the whole site from country, network and bare-IP blocks"
    return None


def check(raw: str | list | None) -> tuple:
    """(clean list, error or None) from user input (one path per line, or a list)."""
    items = raw.splitlines() if isinstance(raw, str) else list(raw or [])
    out: list = []
    for p in (str(x).strip() for x in items):
        if not p or p in out:
            continue
        e = check_one(p)
        if e:
            return [], e
        out.append(p)
    if len(out) > MAX:
        return [], f"At most {MAX} paths"
    return out, None


def _anon_reaches(cfg: dict, path: str) -> bool:
    """Does the Tor / VPN / datacenter scope (cfg["anon"]["paths"], empty = everywhere) include this path?"""
    scope = (cfg.get("anon") or {}).get("paths") or []
    p = norm_path(path).lower()
    return not scope or any(p.startswith(norm_path(s).lower()) for s in scope)


def blockers(cfg: dict, sites: dict) -> tuple:
    """(domain, ip): names of the enabled rule families that would deny a validation fetch for a domain certificate
    (Host = one of the sites) and for an IP-address certificate (Host = the server's IP, no panel site)."""
    domain: list = []
    ip: list = []
    gmode, _ = countries.global_rule(cfg)
    if gmode != "off" or any(countries.effective(cfg, n)["mode"] != "off" for n in sites):
        domain.append("country rules")
    if gmode != "off":  # a bare-IP request matches no site: the global rule applies
        ip.append("country rules")
    a = cfg.get("anon") or {}
    cats = a.get("categories") or {}
    names = {"tor": "Tor", "vpn": "VPN", "datacenter": "Datacenter"}
    blocked = [names[c] for c in ("tor", "vpn", "datacenter") if cats.get(c) == "block"]
    if blocked and _anon_reaches(cfg, ACME_SAMPLE):
        what = " / ".join(blocked) + " = Block"
        exempt_sites = set(a.get("exempt_sites") or [])
        if any(n not in exempt_sites for n in sites):
            domain.append(what)
        ip.append(what)  # exempt sites match by Host name, never the bare IP
    return domain, ip


def _url_allowed(cfg: dict) -> bool:
    """A URL allowlist prefix for every site that covers the validation path. It runs before the country and network
    rules (so it lets validators through those), but after direct-IP blocking."""
    for u in cfg.get("url_allow") or []:
        if u.get("site") or u.get("match") != "prefix":
            continue
        if ACME_PREFIX.startswith(norm_path(u.get("url") or "")):
            return True
    return False


def acme_warning(cfg: dict, sites: dict) -> str | None:
    """Warning text when an enabled rule would deny Let's Encrypt HTTP-01 validation, else None."""
    if covers(cfg.get("network_exempt_paths"), ACME_SAMPLE):
        return None
    domain, ip = blockers(cfg, sites)
    if _url_allowed(cfg):
        domain, ip = [], []
    if cfg.get("block_direct_ip", True):
        ip.append("direct IP blocking")
    where = "no path under 'Paths that skip country, network and bare-IP blocks' (Settings) covers it. Add /.well-known/ there."
    if domain:
        return "Let's Encrypt renewals will fail: {} can deny {} and {}".format(", ".join(domain), ACME_PREFIX, where)
    if ip:
        return (
            "Let's Encrypt renewals of IP-address certificates (e.g. the panel's) will fail: {} can deny {} on the "
            "server's IP address and {} Domain certificates are not affected.".format(", ".join(ip), ACME_PREFIX, where)
        )
    return None
