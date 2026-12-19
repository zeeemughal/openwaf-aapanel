# SPDX-License-Identifier: Apache-2.0
"""Per-entry checks of downloaded IP lists (country database, Tor / VPN / datacenter, crawler and relay exemptions).

The lists are applied unattended by the daily update. An entry that covers special-purpose address space (loopback,
private networks, ...) or is implausibly wide (0.0.0.0/0, ::/1, ...) is never a real exit node, hosting network or
country range: in a block list it would hit the server's own network or half the internet, in an exemption list it
would exempt everybody. Such entries are dropped (and logged); a list whose entries only become too wide after merging
is refused as a whole (the list in use is kept).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Iterable

# special-purpose address space that no downloaded list may contain: the IANA IPv4 / IPv6 special-purpose registries
# (entries that are not globally reachable) plus the transition ranges that embed IPv4 addresses (6to4, Teredo,
# IPv4-compatible / -mapped / SIIT, NAT64)
SPECIAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        # IPv4
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",  # IETF protocol assignments (192.0.0.0/29, .8, .170/31, ...)
        "192.0.2.0/24",  # TEST-NET-1
        "192.88.99.0/24",  # deprecated 6to4 relay anycast
        "192.168.0.0/16",
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # TEST-NET-2
        "203.0.113.0/24",  # TEST-NET-3
        "224.0.0.0/4",
        "240.0.0.0/4",
        # IPv6
        "::/96",  # unspecified, loopback, IPv4-compatible (deprecated)
        "::ffff:0:0/96",  # IPv4-mapped
        "::ffff:0:0:0/96",  # SIIT
        "64:ff9b::/96",  # NAT64
        "64:ff9b:1::/48",  # local-use NAT64
        "100::/64",  # discard-only
        "100:0:0:1::/64",  # dummy prefix
        "2001::/32",  # Teredo
        "2001:2::/48",  # benchmarking
        "2001:10::/28",  # ORCHID (deprecated; ORCHIDv2, 2001:20::/28, is globally reachable)
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4
        "3fff::/20",  # documentation
        "5f00::/16",  # segment routing SIDs
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]
# shortest prefix accepted per IP version (the real lists: datacenter /8 and /20, countries /7 - legacy US blocks)
MIN_PREFIX = {4: 8, 6: 16}
MIN_GEO_PREFIX = {4: 6, 6: 12}
# exemption lists (crawlers, iCloud Private Relay): their widest real entries are /22 (IPv4) and /34 (IPv6)
MIN_EXEMPTION_PREFIX = {4: 16, 6: 32}
# the only characters an IP / CIDR entry may have: no scope ids ("%"), spaces, line breaks or other text that the
# parser might accept and a list file would carry on (one entry per line)
ENTRY_RE = re.compile(r"[0-9A-Fa-f.:/]{2,50}")
LOGGED = 10  # rejected entries named in the log (the rest are counted)


def special(net) -> bool:
    """The network overlaps special-purpose address space."""
    return any(net.version == s.version and net.overlaps(s) for s in SPECIAL_NETS)


def sane(entries: Iterable[str], min_prefix: dict | None = None) -> tuple:
    """(accepted, rejected): accepted entries in their canonical form; rejected: entries that are not a plain IP / CIDR
    (any character besides hex digits, ".", ":", "/"), that overlap special address space, or are wider than
    `min_prefix`."""
    min_prefix = min_prefix or MIN_PREFIX
    accepted, rejected = [], []
    for e in entries:
        net = _net(e)
        if net is None or net.prefixlen < min_prefix[net.version] or special(net):
            rejected.append(repr(e)[1:-1][:60] if net is None else e)
        else:
            accepted.append(str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net))
    return accepted, rejected


def _net(entry):
    if not isinstance(entry, str) or not ENTRY_RE.fullmatch(entry):
        return None
    try:
        return ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None


def clip(net) -> list:
    """`net` without the special address space in it (an empty list when it is all special)."""
    parts = [net]
    for s in SPECIAL_NETS:
        if s.version != net.version:
            continue
        out = []
        for p in parts:
            if not p.overlaps(s):
                out.append(p)
            elif s.supernet_of(p) or s == p:
                continue
            else:  # p contains s
                out.extend(p.address_exclude(s))
        parts = out
    return sorted(parts)


def describe(name: str, rejected: list) -> str:
    """Log line for rejected entries ("" when there are none)."""
    if not rejected:
        return ""
    more = f" and {len(rejected) - LOGGED} more" if len(rejected) > LOGGED else ""
    return "{}: {} entries rejected (special address space or prefix too wide): {}{}".format(
        name, len(rejected), ", ".join(rejected[:LOGGED]), more
    )
