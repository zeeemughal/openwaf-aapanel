# SPDX-License-Identifier: Apache-2.0
"""Anonymous networks: Tor exit nodes, VPN and datacenter / hosting IP ranges, plus optional exemptions.

Sources (downloaded by each server, never bundled):
  tor         Tor Project bulk exit list            https://check.torproject.org/torbulkexitlist
  vpn         X4BNet lists_vpn (MIT)                https://github.com/X4BNet/lists_vpn  output/vpn/
  datacenter  X4BNet lists_vpn (MIT, includes VPN)  output/datacenter/
  crawlers    Google + Bing published crawler IP ranges (exemption)
  relay       Apple iCloud Private Relay egress ranges (exemption)

  anon.py update [--log FILE]   download all lists (keeps the old file when a download fails), then re-apply the config
"""

import csv
import io
import ipaddress
import json
import os
import sys
import time
import urllib.request

from . import paths
from .util import norm_ip, pop_log_arg, redirect_output

ANON_DIR = paths.DATA_DIR + "/anon"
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


def log(msg):
    print("[{}] {}".format(time.strftime("%F %T"), msg), flush=True)


def parse(kind, text):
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


def merge(entries):
    """Merge adjacent / overlapping ranges (Apple's relay list shrinks ~20x: 285k city-level ranges -> 14k), which
    keeps Apache's memory and start-up time down. Same coverage."""
    nets = [ipaddress.ip_network(e, strict=False) for e in entries]
    out = []
    for v in (4, 6):
        for n in ipaddress.collapse_addresses(x for x in nets if x.version == v):
            out.append(str(n.network_address) if n.num_addresses == 1 else str(n))
    return out


def path(name):
    return f"{ANON_DIR}/{name}.txt"


def counts():
    out = {}
    for name in SOURCES:
        try:
            with open(path(name)) as f:
                out[name] = sum(1 for _ in f)
        except OSError:
            out[name] = 0
    return out


def available():
    """{name: file} for lists that exist and are non-empty (only these may be referenced by Apache)."""
    return dict((n, path(n)) for n, c in counts().items() if c)


def _fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "openwaf-aapanel"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read().decode("utf-8", "replace")


def update_one(name):
    src = SOURCES[name]
    entries = []
    for url in src["urls"]:
        entries += parse(src["parser"], _fetch(url))
    if len(entries) < MIN_ENTRIES.get(name, 1):
        raise RuntimeError(f"{name}: only {len(entries)} entries - keeping the previous list")
    entries = merge(entries)
    os.makedirs(ANON_DIR, exist_ok=True)
    tmp = path(name) + ".tmp"
    with open(tmp, "w") as f:
        f.write("".join(e + "\n" for e in entries))
    os.chmod(tmp, 0o644)
    os.rename(tmp, path(name))
    return len(entries)


def update(names=None):
    ok = {}
    for name in names or SOURCES:
        try:
            ok[name] = update_one(name)
            log(f"{name}: {ok[name]} entries")
        except Exception as e:
            log(f"ERROR {name}: {e}")
    state = paths.STATE_DIR + "/anon.json"
    try:
        with open(state) as f:
            st = json.load(f)
    except Exception:
        st = {}
    now = int(time.time())
    for name, n in ok.items():
        st[name] = {"updated": now, "entries": n}
    os.makedirs(paths.STATE_DIR, exist_ok=True)
    with open(state, "w") as f:
        json.dump(st, f)
    return ok


def status():
    try:
        with open(paths.STATE_DIR + "/anon.json") as f:
            return json.load(f)
    except Exception:
        return {}


def in_use(cfg):
    a = cfg.get("anon") or {}
    return any((a.get("categories") or {}).get(c, "off") != "off" for c in CATEGORIES)


def main(argv):
    argv = list(argv)
    log_file = pop_log_arg(argv)
    if log_file:
        redirect_output(log_file)
    if len(argv) > 1 and argv[1] == "update":
        from . import config, engine

        update()
        with config.lock():  # load + apply under the lock: never re-apply settings that the panel just replaced
            cfg = config.load()
            if in_use(cfg) and cfg.get("enabled"):
                r = engine.apply(cfg)
                log(f"Config re-applied: {r.get('msg')}")
        log("Done")
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
