# SPDX-License-Identifier: Apache-2.0
"""Rate rules and access rules: the checks and list operations both panel methods share."""

from __future__ import annotations

import re

from .validate import RATE_NAME_RE, check_url

MAX_RATE_RULES = 50
MAX_ACCESS_RULES = 199
RULE_ID_RE = re.compile(r"^[A-Za-z0-9]{1,16}$")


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
