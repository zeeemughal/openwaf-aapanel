# SPDX-License-Identifier: Apache-2.0
"""Paths that skip the country, Tor / VPN / datacenter and direct-IP (bare IP) rules: cfg["network_exempt_paths"].

One list for all three rule families (Let's Encrypt and other domain validators connect from datacenters in many
countries, and to the bare IP for IP certificates). The skip jumps only those rule blocks: the IP block list, access
rules, URL rules, rate limits and the OWASP rules still apply on these paths.

Matching (rx, covers) is the same as every other plugin path match: the request path is URL-decoded and normalised
first (t:urlDecodeUni,t:normalizePath), and the comparison is case-sensitive (an exemption is never widened by case).
An entry ending in "/" covers everything below it; any other entry covers that path and everything below it as a
whole segment ("/.well-known" covers /.well-known and /.well-known/x, never /.well-knownx). A path with a backslash
(also %5c) is never exempt: normalizePath does not treat it as a separator, but some back ends do (fail closed).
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


def entry_rx(path: str) -> str:
    n = norm_path(path)
    return rx_escape(n) if n.endswith("/") else rx_escape(n) + "(?:/|$)"


def rx(paths: list | None) -> str | None:
    """Anchored regex over the normalised request path (REQUEST_FILENAME after PATH_TF), or None for no entries."""
    parts = [entry_rx(p) for p in paths or [] if p]
    return "^(?!.*\\\\)(?:" + "|".join(parts) + ")" if parts else None


def covers(paths: list | None, request_path: str) -> bool:
    """Would a request for `request_path` (raw, as sent) skip the rules? Mirrors the generated rule."""
    r = rx(paths)
    return bool(r and re.match(r, norm_path(request_path)))


def check(raw: str | list | None) -> tuple:
    """(clean list, error or None) from user input (one path per line, or a list)."""
    items = raw.splitlines() if isinstance(raw, str) else list(raw or [])
    out: list = []
    for p in (str(x).strip() for x in items):
        if not p or p in out:
            continue
        if not PATH_SAFE_RE.match(p):
            return [], f"Invalid path: {p} (it must start with / and contain only URL-safe characters)"
        if norm_path(p) != p:
            return [], f"Invalid path: {p} (write it plainly: no %-encoding, +, //, /./ or /../)"
        if p == "/":
            return [], "/ would exempt the whole site from country, network and bare-IP blocks"
        out.append(p)
    if len(out) > MAX:
        return [], f"At most {MAX} paths"
    return out, None


def _anon_reaches(cfg: dict, path: str) -> bool:
    """Does the Tor / VPN / datacenter scope (cfg["anon"]["paths"], empty = everywhere) include this path?"""
    scope = (cfg.get("anon") or {}).get("paths") or []
    p = norm_path(path).lower()
    return not scope or any(p.startswith(norm_path(s).lower()) for s in scope)


def blockers(cfg: dict, sites: dict) -> list:
    """Names of the enabled rule families that deny requests regardless of the path (before the exemption)."""
    out = []
    gmode, _ = countries.global_rule(cfg)
    if gmode != "off" or any(e["mode"] != "off" for e in countries.site_overrides(cfg, sites).values()):
        out.append("country rules")
    cats = (cfg.get("anon") or {}).get("categories") or {}
    names = {"tor": "Tor", "vpn": "VPN", "datacenter": "Datacenter"}
    blocked = [names[c] for c in ("tor", "vpn", "datacenter") if cats.get(c) == "block"]
    if blocked and _anon_reaches(cfg, ACME_SAMPLE):
        out.append(" / ".join(blocked) + " = Block")
    if cfg.get("block_direct_ip", True):
        out.append("direct IP blocking")
    return out


def _url_allowed(cfg: dict, path: str) -> bool:
    """A URL allowlist entry for every site (prefix / exact) also lets the validators through (it runs earlier)."""
    p = norm_path(path)
    for u in cfg.get("url_allow") or []:
        if u.get("site") or u.get("match") == "regex":
            continue
        want = norm_path(u.get("url") or "")
        if (u.get("match") == "exact" and p == want) or (u.get("match") != "exact" and p.startswith(want)):
            return True
    return False


def acme_warning(cfg: dict, sites: dict) -> str | None:
    """Warning text when a blocking rule family would deny Let's Encrypt HTTP-01 validation, else None."""
    who = blockers(cfg, sites)
    paths = cfg.get("network_exempt_paths")
    if not who or covers(paths, ACME_SAMPLE) or _url_allowed(cfg, ACME_SAMPLE):
        return None
    return (
        "Let's Encrypt renewals will fail: {} can deny {} and no path under 'Paths that skip country, network and "
        "bare-IP blocks' (Settings) covers it. Add /.well-known/ there.".format(", ".join(who), ACME_PREFIX)
    )
