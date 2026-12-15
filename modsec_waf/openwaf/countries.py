# SPDX-License-Identifier: Apache-2.0
"""Country rules: global rule + per-site settings with inheritance ("inherit plus changes").

Global rule  cfg["country"]       = {"mode": "off|block|allow", "list": [...]}  (exempt paths: exempt.py)
Per site     cfg["country_sites"] = {site: {"setting": ..., ...}}

  setting "default"  follow the global rule (also used when a site has no entry)
          "changes"  global rule plus "add" / minus "remove". The changes were made for one global mode
                     ("base_mode"); if the global mode is switched between block and allow later, the changes would
                     flip meaning ("also block IR" -> "also allow IR"), so they are ignored and the site falls back to
                     the global rule with stale=True until someone reviews it.
          "own"      own rule ("own_mode" block|allow, "own_list"), ignores the global rule
          "off"      no country rule for this site (the rest of the WAF still applies)

effective() returns {"mode": "off|block|allow", "list": [...], "source": "global|site|none", "stale": bool}.
"""

from __future__ import annotations

import json
import logging
import os

from .validate import COUNTRY_RE

LOG = logging.getLogger("openwaf.countries")
SETTINGS = ("default", "changes", "own", "off")


def country_list(names_json: str, cc_dir: str) -> list:
    """[{"code", "name"}] sorted by name: aaPanel's country names, plus any code the database has lists for."""
    codes, have = [], set()
    try:
        with open(names_json, encoding="utf-8") as f:
            for c in json.load(f):
                code = (c.get("ab") or "").upper()
                if code and code not in have:  # aaPanel's file lists LC and VC twice
                    codes.append({"code": code, "name": c.get("country_name_en", code)})
                    have.add(code)
    except (OSError, ValueError, AttributeError) as e:
        LOG.warning("country names unavailable (%s): %s", names_json, e)
    try:
        listed = os.listdir(cc_dir)
    except OSError:
        listed = []
    for fn in listed:
        cc = fn.split(".")[0].upper()
        if cc not in have and COUNTRY_RE.match(cc):
            codes.append({"code": cc, "name": cc})
            have.add(cc)
    codes.sort(key=lambda x: x["name"])
    return codes


def _codes(xs):
    return sorted(set(str(x).upper() for x in (xs or [])))


def ranges_loaded(conf_dir: str) -> int:
    """Number of country ranges in the generated geo*.txt files (what Apache has loaded)."""
    total = 0
    try:
        names = [fn for fn in os.listdir(conf_dir) if fn.startswith("geo") and fn.endswith(".txt")]
    except OSError:
        return 0
    for fn in names:
        try:
            with open(os.path.join(conf_dir, fn)) as fh:
                total += sum(1 for _ in fh)
        except OSError as e:
            LOG.warning("cannot count %s: %s", fn, e)
    return total


def global_rule(cfg: dict) -> tuple:
    g = cfg.get("country") or {}
    mode = g.get("mode", "off")
    codes = _codes(g.get("list"))
    if mode not in ("block", "allow") or not codes:
        return "off", []
    return mode, codes


def change_base(cfg: dict) -> str:
    """The mode that 'changes' are expressed in right now: block (also when the global rule is off) or allow."""
    gmode, _ = global_rule(cfg)
    return "allow" if gmode == "allow" else "block"


def effective(cfg: dict, site: str) -> dict:
    gmode, glist = global_rule(cfg)
    s = (cfg.get("country_sites") or {}).get(site) or {}
    setting = s.get("setting", "default")
    inherit = {"mode": gmode, "list": glist, "source": "global" if gmode != "off" else "none", "stale": False}
    if setting == "off":
        return {"mode": "off", "list": [], "source": "site", "stale": False}
    if setting == "own":
        mode, codes = s.get("own_mode", "block"), _codes(s.get("own_list"))
        if mode not in ("block", "allow") or not codes:
            return {"mode": "off", "list": [], "source": "site", "stale": False}
        return {"mode": mode, "list": codes, "source": "site", "stale": False}
    if setting == "changes":
        base = s.get("base_mode", "block")
        if base != change_base(cfg):
            return dict(inherit, stale=True)
        codes = sorted((set(glist) | set(_codes(s.get("add")))) - set(_codes(s.get("remove"))))
        if not codes:
            return {"mode": "off", "list": [], "source": "site", "stale": False}
        return {"mode": base, "list": codes, "source": "site", "stale": False}
    return inherit


def site_overrides(cfg: dict, sites: dict) -> dict:
    """{site: effective} for sites whose effective rule differs from the global rule."""
    gmode, glist = global_rule(cfg)
    out = {}
    for name in sorted(sites):
        e = effective(cfg, name)
        if (e["mode"], e["list"]) != (gmode, glist):
            out[name] = e
    return out


def describe(e: dict, names: dict | None = None) -> str:
    """Human-readable effective rule, e.g. 'Blocks CN, RU' / 'Allows only GB' / 'No country rule'."""
    names = names or {}
    if e["mode"] == "off":
        return "No country rule"
    lst = ", ".join(names.get(c, c) for c in e["list"])
    return ("Blocks " if e["mode"] == "block" else "Allows only ") + lst
