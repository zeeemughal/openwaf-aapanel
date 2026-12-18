# SPDX-License-Identifier: Apache-2.0
"""Anonymous networks: Tor exit nodes, VPN and datacenter / hosting IP ranges, plus optional exemptions.

Sources (downloaded by each server, never bundled):
  tor         Tor Project bulk exit list            https://check.torproject.org/torbulkexitlist
  vpn         X4BNet lists_vpn (MIT)                https://github.com/X4BNet/lists_vpn  output/vpn/
  datacenter  X4BNet lists_vpn (MIT, includes VPN)  output/datacenter/
  crawlers    Google + Bing published crawler IP ranges (exemption)
  relay       Apple iCloud Private Relay egress ranges (exemption)

  anon.py update [--log FILE]   download all lists (keeps the old file when a download fails), then re-apply the config
                                (the daily cron runs lib/lists.py instead: country database + these lists, one re-apply)
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import os
import time

from . import listcheck, paths
from .util import (
    LockTimeout,
    http_get,
    log,
    norm_ip,
    pop_log_arg,
    read_json,
    redirect_output,
    tls_source,
    write_json_atomic,
)

X4B = "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/{}/{}.txt"

SOURCES = {
    "tor": {
        "title": "Tor exit nodes",
        "urls": ["https://check.torproject.org/torbulkexitlist"],
        "parser": "lines",
        "credit": "Tor Project",
    },
    "vpn": {
        "title": "VPN networks",
        "urls": [X4B.format("vpn", "ipv4"), X4B.format("vpn", "ipv6")],
        "parser": "lines",
        "credit": "X4BNet lists_vpn (MIT)",
    },
    "datacenter": {
        "title": "Datacenter / hosting networks",
        "urls": [X4B.format("datacenter", "ipv4"), X4B.format("datacenter", "ipv6")],
        "parser": "lines",
        "credit": "X4BNet lists_vpn (MIT)",
    },
    "crawlers": {
        "title": "Google and Bing crawlers",
        "parser": "google_json",
        "credit": "Google, Microsoft",
        "urls": [
            "https://developers.google.com/search/apis/ipranges/googlebot.json",
            "https://www.bing.com/toolbox/bingbot.json",
        ],
    },
    "relay": {
        "title": "Apple iCloud Private Relay",
        "urls": ["https://mask-api.icloud.com/egress-ip-ranges.csv"],
        "parser": "first_csv_column",
        "credit": "Apple",
    },
}
CATEGORIES = ("tor", "vpn", "datacenter")  # blockable categories, checked in this order
EXEMPTIONS = ("crawlers", "relay")
MIN_ENTRIES = {"tor": 100, "vpn": 1000, "datacenter": 5000, "crawlers": 10, "relay": 10000}  # sanity check per list


def parse(kind: str, text: str) -> list:
    """Return normalised IPs / CIDRs from one downloaded file (invalid lines are skipped)."""
    raw = []
    if kind == "lines":
        raw = [ln.split("#")[0].strip() for ln in text.splitlines()]
    elif kind == "google_json":  # {"prefixes": [{"ipv4Prefix": ...}, {"ipv6Prefix": ...}]}
        for p in json.loads(text).get("prefixes") or []:
            raw.append(p.get("ipv4Prefix") or p.get("ipv6Prefix") or "")
    elif kind == "first_csv_column":
        raw = [row[0] for row in csv.reader(io.StringIO(text)) if row]
    out, seen = [], set()
    for r in raw:
        n = norm_ip(r)
        if n and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def merge(entries: list) -> list:
    """Merge adjacent / overlapping ranges (Apple's relay list shrinks ~20x: 285k city-level ranges -> 14k), which
    keeps Apache's memory and start-up time down. Same coverage."""
    nets = [ipaddress.ip_network(e, strict=False) for e in entries]
    out = []
    for v in (4, 6):
        same_family: list = [x for x in nets if x.version == v]
        for n in ipaddress.collapse_addresses(same_family):
            out.append(str(n.network_address) if n.num_addresses == 1 else str(n))
    return out


def path(name: str) -> str:
    return f"{paths.ANON_DIR}/{name}.txt"


def counts() -> dict:
    out = {}
    for name in SOURCES:
        try:
            with open(path(name)) as f:
                out[name] = sum(1 for _ in f)
        except OSError:
            out[name] = 0
    return out


def available() -> dict:
    """{name: file} for lists that exist and are non-empty (only these may be referenced by Apache)."""
    return dict((n, path(n)) for n, c in counts().items() if c)


def _fetch(url):
    return http_get(url, timeout=120)[0].decode("utf-8", "replace")


def update_one(name: str) -> tuple:
    """Download one list. Returns (entries, changed): an unchanged list is not rewritten."""
    src = SOURCES[name]
    entries = []
    for url in src["urls"]:
        entries += parse(str(src["parser"]), _fetch(url))
    floor = listcheck.MIN_EXEMPTION_PREFIX if name in EXEMPTIONS else listcheck.MIN_PREFIX
    entries, rejected = listcheck.sane(entries, floor)
    if rejected:
        log(listcheck.describe(name, rejected))
    if len(entries) < MIN_ENTRIES.get(name, 1):
        raise RuntimeError(f"{name}: only {len(entries)} entries - keeping the previous list")
    entries = merge(entries)
    _, too_wide = listcheck.sane(entries, floor)
    if too_wide:  # adjacent entries merged into a range wider than MIN_PREFIX: refuse the whole update
        raise RuntimeError(
            "{}: entries merge into too wide ranges ({}) - keeping the previous list".format(name, ", ".join(too_wide[:5]))
        )
    text = "".join(e + "\n" for e in entries)
    try:
        with open(path(name)) as f:
            if f.read() == text:
                return len(entries), False
    except OSError:
        pass
    os.makedirs(paths.ANON_DIR, exist_ok=True)
    tmp = path(name) + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.rename(tmp, path(name))
    return len(entries), True


def update(names: list | None = None, changed: list | None = None) -> dict:
    """Download the lists; names of lists whose content changed are appended to `changed`."""
    ok = {}
    failed = {}
    for name in names or SOURCES:
        try:
            ok[name], diff = update_one(name)
            log("{}: {} entries{}".format(name, ok[name], "" if diff else " (unchanged)"))
            if diff and changed is not None:
                changed.append(name)
        except Exception as e:
            log(f"ERROR {name}: {e}")
            failed[name] = str(e)[:400]
    st = status()
    now = int(time.time())
    for name, n in ok.items():
        st[name] = {"updated": now, "entries": n}
    for name, why in failed.items():  # the list in use stays; the VPN & Datacenter page shows the last error
        st[name] = dict(st.get(name) or {}, error=why, error_time=now)
    write_json_atomic(state_file(), st)
    return ok


def state_file() -> str:
    return paths.STATE_DIR + "/anon.json"


def status() -> dict:
    return read_json(state_file())


def in_use(cfg: dict) -> bool:
    a = cfg.get("anon") or {}
    return any((a.get("categories") or {}).get(c, "off") != "off" for c in CATEGORIES)


def main(argv: list) -> int:
    argv = list(argv)
    log_file = pop_log_arg(argv)
    if log_file:
        redirect_output(log_file)
    if len(argv) > 1 and argv[1] == "update":
        from . import config, engine

        log("HTTPS downloads use the CA certificates from " + tls_source())
        update()
        try:
            with config.lock():  # load + apply under the lock: never re-apply settings that the panel just replaced
                cfg = config.load()
                if in_use(cfg) and cfg.get("enabled"):
                    r = engine.apply(cfg)
                    log(f"Config re-applied: {r.get('msg')}")
        except LockTimeout:
            log("Re-apply skipped: another change is being applied (the next change or daily run picks up the new lists)")
        log("Done")
        return 0
    print(__doc__)
    return 0
