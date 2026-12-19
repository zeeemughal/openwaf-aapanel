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

import contextlib
import csv
import hashlib
import http.client
import io
import ipaddress
import json
import os
import re
import time
import urllib.error

from . import listcheck, listguard, paths
from .util import (
    FileLock,
    LockTimeout,
    TLSVerifyError,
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
DAY = listguard.DAY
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


class SourceError(RuntimeError):
    """The download arrived but the source got it wrong (too few entries, too wide ranges): does not age the list."""


def held_path(name: str, digest: str = "") -> str:
    """A held (refused) update, kept for review: its own file per content (`<name>.held-<sha256 prefix>.txt`), so a
    Block rule never references it and a file a generated rule refers to never changes. Without `digest`: the one the
    state records now ("" when none)."""
    if not digest:
        digest = str(((status().get(name) or {}).get("refused") or {}).get("sha256") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            return ""
    return f"{paths.ANON_DIR}/{name}.held-{digest[:16]}.txt"


def cleanup_held(keep) -> int:
    """Delete held files neither the given rules (`keep`: paths) nor the state still use. Returns the count."""
    keep = set(keep)
    st = status()
    for name in SOURCES:
        p = held_path(name) if isinstance(st.get(name), dict) else ""
        if p:
            keep.add(p)
    n = 0
    for fn in os.listdir(paths.ANON_DIR) if os.path.isdir(paths.ANON_DIR) else []:
        p = os.path.join(paths.ANON_DIR, fn)
        if re.fullmatch(r"[a-z]+\.held(-[0-9a-f]{16})?\.txt", fn) and p not in keep:
            with contextlib.suppress(OSError):
                os.remove(p)
                n += 1
    return n


def history_dir() -> str:
    return paths.STATE_DIR + "/list-history"


def _item(st: dict, name: str) -> dict:
    item = st.get(name) if isinstance(st, dict) else None
    item = dict(item) if isinstance(item, dict) else {}
    if not isinstance(item.get("refused"), dict):
        item.pop("refused", None)
    return item


def _age(item: dict, now: float) -> float:
    """Seconds since the list in use was last confirmed current; frozen while an update is held. Never wider when
    unsure: 0 without a valid time."""
    refused = item.get("refused")
    if refused:
        age = refused.get("age")
        return float(age) if isinstance(age, (int, float)) and not isinstance(age, bool) and 0 <= age < 10000 * DAY else 0.0
    confirmed = listguard.when(item.get("confirmed") or item.get("updated"), now)
    return now - confirmed if confirmed else 0.0


def _network_error(e: BaseException) -> bool:
    """A download that did not arrive (network, TLS, server error, timeout) - it ages the list in use. An HTTP 4xx or
    content the source got wrong does not."""
    if isinstance(e, urllib.error.HTTPError):
        return e.code >= 500 or e.code == 429
    return isinstance(e, (urllib.error.URLError, OSError, http.client.HTTPException, TLSVerifyError))


def _write(path_: str, text: str) -> None:
    os.makedirs(paths.ANON_DIR, exist_ok=True)
    tmp = path_ + ".tmp"
    with open(tmp, "w") as f:
        f.write(text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, path_)


def download(name: str) -> list:
    """Download one list, checked entry by entry (listcheck) and merged. Raises SourceError when the source got it
    wrong (too few entries, ranges too wide after merging); network errors propagate."""
    src = SOURCES[name]
    entries = []
    for url in src["urls"]:
        entries += parse(str(src["parser"]), _fetch(url))
    floor = listcheck.MIN_EXEMPTION_PREFIX if name in EXEMPTIONS else listcheck.MIN_PREFIX
    entries, rejected = listcheck.sane(entries, floor)
    if rejected:
        log(listcheck.describe(name, rejected))
    if len(entries) < MIN_ENTRIES.get(name, 1):
        raise SourceError(f"{name}: only {len(entries)} entries - keeping the previous list")
    entries = merge(entries)
    _, too_wide = listcheck.sane(entries, floor)
    if too_wide:  # adjacent entries merged into a range wider than the floor: refuse the whole update
        raise SourceError(
            "{}: entries merge into too wide ranges ({}) - keeping the previous list".format(name, ", ".join(too_wide[:5]))
        )
    return entries


def update_one(name: str, item: dict | None = None, now: float | None = None) -> tuple:
    """Download one list and apply it unless it changes far more than normal churn (listguard): then it is HELD -
    the list in use is kept, the update goes to <name>.held.txt and listguard.Held is raised. Returns (entries,
    changed); an unchanged list is not rewritten."""
    now = time.time() if now is None else now
    item = item or {}
    entries = download(name)
    text = "".join(e + "\n" for e in entries)
    try:
        with open(path(name)) as f:
            old_text = f.read()
    except OSError:
        old_text = ""
    if old_text == text:  # also ends a hold: the source went back to the list in use
        return len(entries), False
    old = old_text.split()
    guard = listguard.Guard(history_dir(), name)
    age = _age(item, now)
    refused = item.get("refused") or {}
    problem = guard.problem(
        old,
        entries,
        age,
        listguard.when(refused.get("since"), now),
        listguard.when((item.get("cooling") or {}).get("since"), now),
        now,
    )
    if problem:
        digest = hashlib.sha256(text.encode()).hexdigest()
        _write(held_path(name, digest), text)  # temp file + rename: never a half-written held list
        guard.add_held_space(old, entries)
        change = listguard.Change(old, entries)
        monitor = name in listguard.MONITOR_HELD and change.added_entries <= max(
            listguard.MAX_CHANGE * len(old), listguard.MIN_ENTRY_CHANGE
        )
        raise listguard.Held(
            f"{name}: update held - {problem}; the list in use is kept and the next download is checked again",
            digest,
            problem,
            change.summary(),
            age,
            monitor,
            bool(listguard.hard_problem(old, entries)),
        )
    _write(path(name), text)
    snaps = guard.snapshots()
    if old and snaps:  # the copy being replaced was last confirmed current then
        guard.set_confirmed(snaps[-1][0], listguard.when(item.get("confirmed") or item.get("updated"), now) or now)
    guard.add_snapshot(text, int(now), reset=not old)
    guard.prune(now - (listguard.WINDOW_DAYS + 1) * DAY)
    return len(entries), True


def lists_lock():
    """One list update at a time (daily cron, the panel's Update / Accept): a second one fails at once."""
    return FileLock.get(paths.STATE_DIR + "/lists.lock").hold(timeout=0)


def update(names: list | None = None, changed: list | None = None, held_changed: list | None = None) -> dict:
    """Download the lists; names of lists whose content changed are appended to `changed`, those whose held update a
    monitor-mode rule may use changed (new hold, other held content, hold ended) to `held_changed`."""
    try:
        with lists_lock():
            return _update(names, changed, held_changed)
    except LockTimeout:
        log("another list update is running - try again when it is done")
        return {}


def _update(names, changed, held_changed) -> dict:
    ok: dict = {}
    st = status()
    now = int(time.time())
    for name in names or SOURCES:
        item = _item(st, name)
        before = item.get("refused") or {}
        try:
            n, diff = update_one(name, item, now)
            ok[name] = n
            log("{}: {} entries{}".format(name, n, "" if diff else " (unchanged)"))
            new = {"updated": now, "confirmed": now, "entries": n}
            cooling = listguard.when((item.get("cooling") or {}).get("since"), now)
            if cooling and now < cooling + listguard.COOLING_DAYS * DAY:
                new["cooling"] = {"since": int(cooling)}  # a hold ended: parts of it stay held for a while
            st[name] = new
            if diff and changed is not None:
                changed.append(name)
            if before and held_changed is not None:
                held_changed.append(name)
        except listguard.Held as e:
            log(f"HELD {name}: {e} ({e.summary}); held list sha256 {e.digest}")
            since = listguard.when(before.get("since"), now) or now
            age = before.get("age") if before else int(e.age)
            age = age if isinstance(age, (int, float)) and not isinstance(age, bool) and age >= 0 else 0
            item["refused"] = {
                "time": now,
                "since": int(since),
                "age": age,
                "sha256": e.digest,
                "problem": e.problem,
                "summary": e.summary,
                "monitor": e.monitor,
                "beyond_hard_cap": e.beyond_hard_cap,
            }
            item["cooling"] = {"since": now}
            item["error"], item["error_time"] = str(e)[:400], now
            st[name] = item
            if before.get("sha256") != e.digest and held_changed is not None:
                held_changed.append(name)
        except Exception as e:
            log(f"ERROR {name}: {e}")
            item["error"], item["error_time"] = str(e)[:400], now
            if not _network_error(e) and not item.get("refused"):
                item["confirmed"] = now  # the source answered: its mistake does not widen the allowance (age)
            st[name] = item
    write_json_atomic(state_file(), st)
    return ok


def held_available(st: dict | None = None) -> dict:
    """{name: file} of held updates monitor-mode rules may use (tor, vpn, datacenter): only the exact content whose
    SHA-256 the state records, and only if it passed the entry rule. Block rules never use them."""
    st = status() if st is None else st
    out = {}
    for name in listguard.MONITOR_HELD:
        refused = _item(st, name).get("refused") or {}
        digest = str(refused.get("sha256") or "")
        if not re.fullmatch(r"[0-9a-f]{64}", digest) or refused.get("monitor") is not True:
            continue
        try:
            with open(held_path(name, digest), "rb") as f:
                data = f.read()
        except OSError:
            continue
        if data and hashlib.sha256(data).hexdigest() == digest:
            out[name] = held_path(name, digest)
    return out


def accept(name: str, sha256: str, beyond_hard_cap: bool = False) -> str:
    """Apply the held update an admin reviewed: exactly the stored bytes whose SHA-256 is `sha256`. Refused beyond
    the hard limit unless `beyond_hard_cap`. Starts the budget history afresh. Raises RuntimeError (nothing changes)."""
    if name not in SOURCES:
        raise RuntimeError("Unknown list")
    with lists_lock():
        st = status()
        item = _item(st, name)
        refused = item.get("refused") or {}
        held = str(refused.get("sha256") or "")
        if not held:
            raise RuntimeError(f"{name}: nothing is held (a later download may have been applied by itself)")
        if not sha256 or sha256.strip().lower() != held.lower():
            raise RuntimeError(f"{name}: the held list changed since you looked at it - review it again")
        if not re.fullmatch(r"[0-9a-f]{64}", held):
            raise RuntimeError(f"{name}: the held list's record is damaged - not applied")
        try:
            with open(held_path(name, held), "rb") as f:
                data = f.read()
        except OSError as e:
            raise RuntimeError(f"{name}: the held list is gone ({e})") from e
        if hashlib.sha256(data).hexdigest() != held:
            raise RuntimeError(f"{name}: the held file does not match its SHA-256 - not applied")
        entries = data.decode().split()
        floor = listcheck.MIN_EXEMPTION_PREFIX if name in EXEMPTIONS else listcheck.MIN_PREFIX
        if listcheck.sane(entries, floor)[1]:
            raise RuntimeError(f"{name}: the held list has entries that are not allowed - not applied")
        try:
            with open(path(name)) as f:
                old = f.read().split()
        except OSError:
            old = []
        hard = listguard.hard_problem(old, entries)
        if hard and not beyond_hard_cap:
            raise RuntimeError(f"{name}: {hard} - to apply it anyway, confirm 'beyond the hard limit'")
        summary = listguard.Change(old, entries).summary()
        text = data.decode()
        _write(path(name), text)
        guard = listguard.Guard(history_dir(), name)
        now = int(time.time())
        guard.add_snapshot(text, now, reset=True)
        guard.forget_holds()
        st[name] = {"updated": now, "confirmed": now, "entries": len(entries)}
        write_json_atomic(state_file(), st)
        log(f"{name}: held update accepted (sha256 {held}{', beyond the hard limit' if hard else ''}): {summary}")
        return summary


def state_file() -> str:
    return paths.STATE_DIR + "/anon.json"


def status() -> dict:
    """The lists' state: {} when missing, damaged or not an object; entries that are not objects are dropped."""
    st = read_json(state_file(), {})
    return {k: v for k, v in st.items() if isinstance(v, dict)} if isinstance(st, dict) else {}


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
