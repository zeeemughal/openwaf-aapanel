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
from typing import Iterable

# special-purpose address space (RFC 6890 and successors) that no downloaded list may contain
SPECIAL_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
]
# shortest prefix accepted per IP version (the real lists: datacenter /8 and /20; countries /7 - legacy US blocks)
MIN_PREFIX = {4: 8, 6: 16}
MIN_GEO_PREFIX = {4: 6, 6: 12}
LOGGED = 10  # rejected entries named in the log (the rest are counted)


def special(net) -> bool:
    """The network overlaps special-purpose address space."""
    return any(net.version == s.version and net.overlaps(s) for s in SPECIAL_NETS)


def sane(entries: Iterable[str], min_prefix: dict | None = None) -> tuple:
    """(accepted, rejected): entries overlapping special address space or wider than `min_prefix` are rejected."""
    min_prefix = min_prefix or MIN_PREFIX
    accepted, rejected = [], []
    for e in entries:
        net = ipaddress.ip_network(e, strict=False)
        if net.prefixlen < min_prefix[net.version] or special(net):
            rejected.append(e)
        else:
            accepted.append(e)
    return accepted, rejected


def describe(name: str, rejected: list) -> str:
    """Log line for rejected entries ("" when there are none)."""
    if not rejected:
        return ""
    more = f" and {len(rejected) - LOGGED} more" if len(rejected) > LOGGED else ""
    return "{}: {} entries rejected (special address space or prefix too wide): {}{}".format(
        name, len(rejected), ", ".join(rejected[:LOGGED]), more
    )
