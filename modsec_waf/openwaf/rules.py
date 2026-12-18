# SPDX-License-Identifier: Apache-2.0
"""Rate rules and access rules: the checks and list operations both panel methods share."""

from __future__ import annotations

import hashlib
import re

from .validate import RATE_NAME_RE, check_url

MAX_RATE_RULES = 50  # stored (enabled or not)
# Rate-limit counters live in ModSecurity persistent collections keyed by the client IP. One SDBM record holds at most
# 1008 bytes (key + packed variables); a record that does not fit is silently NOT stored - the client is never counted.
# Each enabled rule keeps one counter (+ its __expire_ variable) in the record of its collection, so the rules are spread
# over three collections, at most RATE_RULES_PER_COLLECTION each (worst case measured and checked by
# tests/test_rate_records.py: full-length IPv6 key, 10-digit values). Only collections whose parallel updates
# ModSecurity merges - it records a variable's original value under the collection's name and merges only when the
# names match: setrsc (default_RESOURCE), setsid (default_SESSION), setuid (default_USER); NOT initcol:resource
# (named "resource", originals recorded as "<webappid>_resource": the last writer wins). tools/ci/e2e.sh checks the
# merge per collection. `ip` / `global` also merge but are the OWASP CRS default collections (901320, plugins): their
# variables would land in the plugin's per-client records.
RATE_COLLECTIONS = ("resource", "session", "user")
RATE_RULES_PER_COLLECTION = 10
MAX_ENABLED_RATE_RULES = RATE_RULES_PER_COLLECTION * len(RATE_COLLECTIONS)
MAX_ACCESS_RULES = 199
RULE_ID_RE = re.compile(r"^[A-Za-z0-9]{1,16}$")


def rate_key(rule: dict) -> str:
    """The rule's counter variable: derived from its id and what a counter means for it (action, limit, window, ban).
    Unchanged by edits of its name / scope and by changes of other rules; an edit of those four starts new counters
    (the old ones are deleted like a removed rule's), so a ban or sentinel of the old settings never carries over."""
    penalty = int(rule.get("penalty") or 0) if rule.get("action") == "block" else 0
    basis = "{}|{}|{}|{}|{}".format(rule["id"], rule.get("action"), rule.get("limit"), rule.get("window"), penalty)
    return "rl" + hashlib.sha256(basis.encode()).hexdigest()[:6]


def _collection_load(rules: list) -> dict:
    n = dict.fromkeys(RATE_COLLECTIONS, 0)
    for r in rules:
        if r.get("enabled") and r.get("collection") in n:
            n[r["collection"]] += 1
    return n


def place_rate_rule(rules: list, rule: dict) -> str | None:
    """Give an enabled rule a collection with room (its own if that has room, else the least used one). Returns an error
    when all are full, or when its counter key would equal another enabled rule's. A disabled rule keeps its value."""
    if not rule.get("enabled"):
        return None
    key = rate_key(rule)
    if any(r is not rule and r["id"] != rule["id"] and r.get("enabled") and rate_key(r) == key for r in rules):
        return "This rule's counter key collides with another rule - delete and re-create it"
    load = _collection_load([r for r in rules if r["id"] != rule["id"]])
    if rule.get("collection") in load and load[rule["collection"]] < RATE_RULES_PER_COLLECTION:
        return None
    free = [c for c in RATE_COLLECTIONS if load[c] < RATE_RULES_PER_COLLECTION]
    if not free:
        return f"At most {MAX_ENABLED_RATE_RULES} rate rules can be enabled at the same time - disable or delete one first"
    rule["collection"] = min(free, key=lambda c: (load[c], RATE_COLLECTIONS.index(c)))
    return None


def normalize_rate_rules(rules: list) -> list:
    """Upgrade / repair: every enabled rule gets a collection with room - rules that have one keep it where possible
    (their counters stay), then the others in list order. A rule that does not fit (more than MAX_ENABLED_RATE_RULES
    enabled, a counter key collision, an invalid id) is DISABLED - never dropped - and named in the returned messages
    (shown on the Rate limiting page). Never raises."""
    notes = []
    placed: list = []
    enabled = [r for r in rules if isinstance(r, dict) and r.get("enabled")]
    for r in enabled:
        if r.get("collection") not in RATE_COLLECTIONS:
            r.pop("collection", None)
    for r in sorted(enabled, key=lambda r: 0 if r.get("collection") else 1):  # stable: list order within each group
        e = None if RULE_ID_RE.match(str(r.get("id") or "")) else "invalid rule id"
        e = e or place_rate_rule(placed + [r], r)
        if e:
            r["enabled"] = False
            notes.append("Rate rule '{}' was disabled: {}".format(str(r.get("name") or r.get("id"))[:60], e))
        else:
            placed.append(r)
    return notes


def check_rule_name(rules: list, name: str, rule_id: str) -> str | None:
    if not RATE_NAME_RE.match(name or ""):
        return "Name: 1-60 letters, digits, spaces, - _ . ( ) /"
    if any(r["name"] == name and r["id"] != rule_id for r in rules):
        return "A rule with this name already exists"
    return None


def check_scope(site: str, path: str, match: str, sites: dict) -> str | None:
    """Site (optional, must exist) and path (optional, validated with its match type)."""
    if path:
        return check_url(path, match, site, sites)
    if site and site not in sites:
        return "Unknown site"
    return None


def upsert(rules: list, rule: dict, maximum: int, what: str) -> str | None:
    """Replace the rule with the same id, or append it (at most `maximum` rules). Returns an error or None."""
    if not RULE_ID_RE.match(rule.get("id") or ""):
        return "Invalid rule id"
    for k, r in enumerate(rules):
        if r["id"] == rule["id"]:
            rules[k] = rule
            return None
    if len(rules) >= maximum:
        return f"Maximum {maximum} {what}"
    rules.append(rule)
    return None


def toggle_rule(rules: list, rule_id: str, enabled: bool) -> dict | None:
    """Enable / disable a rule in place; returns it, or None when there is no such rule."""
    for r in rules:
        if r["id"] == rule_id:
            r["enabled"] = bool(enabled)
            return r
    return None


def delete_rule(rules: list, rule_id: str) -> list:
    return [r for r in rules if r["id"] != rule_id]
