# SPDX-License-Identifier: Apache-2.0
"""Rate-limit counters of removed and disabled rules.

A rule's counter lives in the client's record of its collection until it expires: after the window, or after the ban
(`penalty`, up to 30 days). The counter of a rule that was removed or disabled would stay there that long, next to the
counters of the rules that replaced it, and could make the record too large to be stored (ModSecurity then silently
stops counting that client). So every apply remembers the counters of the rules it enables, and the counters that were
in use before but are not any more are deleted from a client's record whenever the collection is opened - until they
would have expired anyway (`until`).

State: <state dir>/rate_removed.json
  {"live": {"<collection>:<key>": seconds a counter of this rule can live, ...}   (the rules enabled by the last apply)
   "removed": [{"collection", "key", "until"}, ...]}
At most MAX_ENTRIES removed counters are kept (those that expire last). Written only after Apache accepted the rules
that use it; an unreadable file counts as empty.
"""

from __future__ import annotations

import copy
import logging
import math
import os
import time

from . import paths
from .generator import RATE_KEY_RE
from .rules import RATE_COLLECTIONS, normalize_rate_rules, rate_key
from .util import read_json, write_json_atomic

LOG = logging.getLogger("openwaf.ratestate")

MAX_ENTRIES = 300  # deletes on one rule line; 10 replacements of all 30 enabled rules within their lifetime
MARGIN = 120  # s on top of a counter's lifetime (clock steps, requests in flight)


def path() -> str:
    return os.path.join(paths.STATE_DIR, "rate_removed.json")


def lifetime(rule: dict) -> int:
    """Seconds a counter of this rule can live: the window, or the ban (max(ban, window): generator.rate_rules)."""
    window = int(rule.get("window") or 0)
    penalty = int(rule.get("penalty") or 0) if rule.get("action") == "block" else 0
    return max(window, penalty) + MARGIN


def live_keys(cfg: dict) -> dict:
    """{"collection:key": lifetime} of the enabled rules of `cfg` - placed exactly as the generator places them (on a
    copy), so a rule the generator uses is never missing here."""
    placed = [copy.deepcopy(r) for r in cfg.get("rate_rules") or [] if isinstance(r, dict) and r.get("enabled")]
    normalize_rate_rules(placed)  # what does not fit is disabled on the copy (the generator refuses such a config)
    out = {}
    for r in placed:
        if r.get("enabled") and r.get("collection") in RATE_COLLECTIONS:
            out["{}:{}".format(r["collection"], rate_key(r))] = lifetime(r)
    return out


def _num(v) -> int | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return None
    return int(v)


def _pair(text) -> tuple | None:
    if not isinstance(text, str) or text.count(":") != 1:
        return None
    c, k = text.split(":")
    return (c, k) if c in RATE_COLLECTIONS and RATE_KEY_RE.match(k) else None


def load() -> dict:
    """{"live": {...}, "removed": [...]} - only well-formed entries; never raises."""
    try:
        data = read_json(path(), {})
        live = {}
        for k, v in (data.get("live") or {}).items() if isinstance(data, dict) else []:
            n = _num(v)
            if _pair(k) and n is not None and n > 0:
                live[k] = n
        removed = []
        for e in (data.get("removed") or []) if isinstance(data, dict) else []:
            if not isinstance(e, dict):
                continue
            until = _num(e.get("until"))
            p = _pair("{}:{}".format(e.get("collection"), e.get("key")))
            if p and until is not None:
                removed.append({"collection": p[0], "key": p[1], "until": until})
        return {"live": live, "removed": removed}
    except Exception as e:  # noqa: BLE001 - a broken state file must never stop an apply
        LOG.warning("rate limits: %s unreadable (%s) - counters of removed rules are not deleted", path(), e)
        return {"live": {}, "removed": []}


def update(state: dict, live: dict, now: float) -> tuple:
    """(removed counters after applying `live`, how many could not be kept): those of the previous apply that are not
    live any more (from now until their lifetime ends), plus the earlier ones that have not expired; never one that is
    live again. At most MAX_ENTRIES (those that expire last); the rest expire by themselves."""
    until: dict = {}
    for e in state.get("removed") or []:
        p = (e["collection"], e["key"])
        until[p] = max(until.get(p, 0), int(e["until"]))
    for k, life in (state.get("live") or {}).items():
        pair = _pair(k)
        if k not in live and pair:
            until[pair] = max(until.get(pair, 0), int(now) + int(life))
    current = {_pair(k) for k in live}
    kept = [{"collection": c, "key": k, "until": t} for (c, k), t in until.items() if (c, k) not in current and t > now]
    kept.sort(key=lambda e: (-e["until"], e["collection"], e["key"]))
    dropped = max(0, len(kept) - MAX_ENTRIES)
    if dropped:
        LOG.warning(
            "rate limits: %d counters of removed rules - the %d that expire first are no longer deleted from clients' "
            "records (they expire by themselves)",
            len(kept),
            dropped,
        )
        kept = kept[:MAX_ENTRIES]
    return kept, dropped


def save(live: dict, removed: list, dropped: int = 0) -> None:
    data = {"live": live, "removed": removed}
    if dropped:
        data["dropped"] = {"count": int(dropped), "time": int(time.time())}
    write_json_atomic(path(), data, mode=0o600)


def dropped() -> dict | None:
    """{"count", "time"} when the last apply could not keep every removed counter (shown on the Rate limiting page)."""
    d = read_json(path(), {})
    d = d.get("dropped") if isinstance(d, dict) else None
    if isinstance(d, dict) and _num(d.get("count")) and _num(d.get("time")):
        return {"count": int(d["count"]), "time": int(d["time"])}
    return None


def pairs(removed: list) -> list:
    return [(e["collection"], e["key"]) for e in removed]
