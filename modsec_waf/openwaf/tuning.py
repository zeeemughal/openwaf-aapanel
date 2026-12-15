# SPDX-License-Identifier: Apache-2.0
"""One-click narrow exclusion from a log event: "exclude this field from these rules on this path (and site)".

The event stores the field each OWASP rule matched (collector.extras: rule_targets, plain names only). The proposal
is an ordinary exclusion entry - {"rules", "target", "url": the event's path, "match": "exact", "site"} - so it is
generated like every exclusion (generator.exclusion_rules: a runtime ctl:ruleRemoveTargetById scoped to the path and
site). The field name comes from the request (an attacker chooses it): it must be a plain name
(collector.SAFE_TARGET_RE) before it can enter a rule, only CRS rule ids qualify, and only the field NAME is stored,
never the matched value.
"""

from __future__ import annotations

import json
import time
import zlib
from contextlib import closing

from . import collector, generator, validate
from .util import norm_path

PREVIEW_DAYS = 30
PREVIEW_MAX_EVENTS = 2000


def site_of(host: str, sites: dict) -> str:
    """The panel site a Host header belongs to ('' if none)."""
    host = (host or "").lower()
    for name, s in sites.items():
        if host in [d.lower() for d in s.get("domains") or []]:
            return name
    return ""


def _event(eid: int, db_path: str | None = None):
    with closing(collector.open_db(db_path)) as db:
        return db.execute("SELECT id, site, uri, rule_targets, detail FROM events WHERE id=?", (eid,)).fetchone()


def pairs(rule_targets: str) -> list:
    """'941100=ARGS:a,941160=ARGS:a' -> [("941100", "ARGS:a"), ...] (only well-formed, safe entries)."""
    out = []
    for item in (rule_targets or "").split(","):
        rid, _, t = item.partition("=")
        if collector.is_crs_rule(rid) and collector.safe_target(t):
            out.append((rid, t))
    return out


def proposal(
    eid: int, target: str, sites: dict, with_site: bool = True, rules: list | None = None, db_path: str | None = None
) -> tuple:
    """(exclusion entry, None) or (None, error) for event `eid` and one of its matched fields."""
    row = _event(eid, db_path)
    if not row:
        return None, "Event not found"
    _id, host, uri, rule_targets, _blob = row
    if not collector.safe_target(target):
        return None, "This field name cannot be used in a rule (only letters, digits, _ - . [ ] after the collection)"
    hit = [rid for rid, t in pairs(rule_targets) if t == target]
    if not hit:
        return None, "No OWASP rule of this event matched " + target
    if rules:
        bad = [r for r in rules if r not in hit]
        if bad:
            return None, "Rule {} did not match {} in this event".format(", ".join(bad), target)
        hit = [r for r in hit if r in rules]
    path = (uri or "").split("?", 1)[0]
    e = validate.check_url(path, "exact")
    if not e and norm_path(path) != path:
        # the path comes from the request too: only a plain one (no %-encoding, //, /./, /../) is taken over as is
        e = "it is not a plain path (%-encoding, //, /./ or /../) - create the exclusion by hand in Rules & Exclusions"
    if e:
        return None, "The event's path cannot be used for an exclusion: " + e
    site = site_of(host, sites) if with_site else ""
    if with_site and not site:
        return None, (
            "The event's host ({}) is not one of the panel's site names (e.g. a wildcard domain or another host) - "
            "create the exclusion by hand in Rules & Exclusions with the right site".format(host or "-")
        )
    return {"rules": hit, "target": target, "url": path, "match": "exact", "site": site}, None


def same(a: dict, b: dict) -> bool:
    return all(a.get(k) == b.get(k) for k in ("target", "url", "match", "site")) and sorted(a.get("rules") or []) == sorted(
        b.get("rules") or []
    )


def generated_rule(ex: dict, sites: dict) -> str:
    """The ModSecurity rule the exclusion becomes (rule id as it would be numbered last)."""
    pre, post = generator.exclusion_rules({"exclusions": [ex]}, sites)
    return "\n".join(pre + post)


def _score_without(entry: dict, removed: set) -> int:
    """Inbound anomaly score of a stored event without the matches of `removed` (rule id, field)."""
    raw = [m for m in (entry.get("audit_data") or {}).get("messages") or [] if isinstance(m, str)]
    score = 0
    for text, m in zip(raw, collector.parse_messages(raw)):
        if not collector.is_crs_rule(m["id"]) or not 911000 <= int(m["id"]) < 949000:
            continue
        if (m["id"], collector.message_target(text)) in removed:
            continue
        score += collector.SEVERITY_POINTS.get(m["severity"].upper(), 0)
    return score


def impact(ex: dict, sites: dict, cfg: dict, now: int | None = None, db_path: str | None = None) -> dict:
    """Events of the last PREVIEW_DAYS days this exclusion touches: same path (and site), one of the rules matched the
    field. `below` = how many of them would have stayed under the anomaly threshold without those matches."""
    now = now or int(time.time())
    hosts = list((sites.get(ex["site"]) or {}).get("domains") or []) if ex.get("site") else []
    where = "ts>=? AND (uri=? OR uri LIKE ?) AND rule_targets LIKE ?"
    params: list = [now - PREVIEW_DAYS * 86400, ex["url"], ex["url"].replace("%", "\\%").replace("_", "\\_") + "?%"]
    params.append("%=" + ex["target"].replace("%", "\\%").replace("_", "\\_") + "%")
    where = where.replace("LIKE ?", "LIKE ? ESCAPE '\\'")
    if hosts:
        where += f" AND site IN ({','.join('?' * len(hosts))})"
        params += hosts
    removed = {(r, ex["target"]) for r in ex["rules"]}
    touched = below = 0
    ips: dict = {}
    with closing(collector.open_db(db_path)) as db:
        for _eid, rule_targets, action, ip, blob in db.execute(
            f"SELECT id, rule_targets, action, ip, detail FROM events WHERE {where} ORDER BY id DESC LIMIT ?",
            params + [PREVIEW_MAX_EVENTS],
        ):
            if not removed & set(pairs(rule_targets)):
                continue
            touched += 1
            ips[ip] = ips.get(ip, 0) + 1
            try:
                entry = json.loads(zlib.decompress(blob).decode("utf-8", "replace"))
            except Exception:
                continue
            host = collector.header((entry.get("request") or {}).get("headers"), "host").lower().split(":")[0]
            thr = int(((cfg.get("_modes") or {}).get("thresholds") or {}).get(host) or cfg.get("inbound_threshold", 5) or 5)
            if action in ("blocked", "monitored", "server") and _score_without(entry, removed) < thr:
                below += 1
    return {
        "days": PREVIEW_DAYS,
        "events": touched,
        "below": below,
        "ips": sorted(({"ip": k, "count": v} for k, v in ips.items()), key=lambda x: -x["count"])[:10],
    }
