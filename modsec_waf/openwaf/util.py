# SPDX-License-Identifier: Apache-2.0
"""Small helpers shared by the plugin (pure Python)."""

import ipaddress
import re


def ok(msg="Success", **extra):
    r = {"status": True, "msg": msg}
    r.update(extra)
    return r


def err(msg):
    return {"status": False, "msg": msg}


def arg(args, key, default=None):
    """Read a request parameter from the panel's dict_obj (or a plain dict in tests)."""
    try:
        if isinstance(args, dict):
            v = args.get(key)
        elif key in args:
            v = getattr(args, key)
        else:
            v = None
        return v if v is not None else default
    except Exception:
        return default


def to_int(v, default, lo=None, hi=None):
    try:
        v = int(str(v).strip())
    except Exception:
        return default
    if lo is not None and v < lo:
        v = lo
    if hi is not None and v > hi:
        v = hi
    return v


def to_bool(v):
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def norm_ip(raw):
    """Validate an IP / CIDR and return the form @ipMatchFromFile accepts (a /32 or /128 entry stops Apache)."""
    raw = (raw or "").strip()
    if not raw:
        return None
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            if net.prefixlen == net.max_prefixlen:
                return str(net.network_address)
            return str(net)
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def esc(s):
    """Escape a value for use inside a double-quoted ModSecurity operator/action argument."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def rx_escape(s):
    return re.sub(r"([.^$*+?(){}\[\]|\\/])", r"\\\1", s)
