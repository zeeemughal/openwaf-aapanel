# SPDX-License-Identifier: Apache-2.0
"""Country rules: global rule + per-site settings with inheritance ("inherit plus changes").

Global rule  cfg["country"]       = {"mode": "off|block|allow", "list": [...], "exempt_paths": [...]}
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

SETTINGS = ("default", "changes", "own", "off")


def _codes(xs):
    return sorted(set(str(x).upper() for x in (xs or [])))


def global_rule(cfg):
    g = cfg.get("country") or {}
    mode = g.get("mode", "off")
    codes = _codes(g.get("list"))
    if mode not in ("block", "allow") or not codes:
        return "off", []
    return mode, codes


def change_base(cfg):
    """The mode that 'changes' are expressed in right now: block (also when the global rule is off) or allow."""
    gmode, _ = global_rule(cfg)
    return "allow" if gmode == "allow" else "block"


def effective(cfg, site):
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


def site_overrides(cfg, sites):
    """{site: effective} for sites whose effective rule differs from the global rule."""
    gmode, glist = global_rule(cfg)
    out = {}
    for name in sorted(sites):
        e = effective(cfg, name)
        if (e["mode"], e["list"]) != (gmode, glist):
            out[name] = e
    return out


def describe(e, names=None):
    """Human-readable effective rule, e.g. 'Blocks CN, RU' / 'Allows only GB' / 'No country rule'."""
    names = names or {}
    if e["mode"] == "off":
        return "No country rule"
    lst = ", ".join(names.get(c, c) for c in e["list"])
    return ("Blocks " if e["mode"] == "block" else "Allows only ") + lst
