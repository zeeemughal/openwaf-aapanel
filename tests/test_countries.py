# SPDX-License-Identifier: Apache-2.0
"""Per-site country rules with inheritance ("inherit plus changes")."""

from openwaf import config, countries, generator
from modsec_lint import lint


def cfg_with(global_mode="block", global_list=("CN", "RU"), sites=None):
    cfg = config.defaults()
    cfg["country"] = {"mode": global_mode, "list": list(global_list), "exempt_paths": ["/.well-known/"]}
    cfg["country_sites"] = sites or {}
    return cfg


def test_default_follows_global():
    cfg = cfg_with()
    assert countries.effective(cfg, "a.org") == {"mode": "block", "list": ["CN", "RU"], "source": "global", "stale": False}


def test_changes_add_and_remove():
    cfg = cfg_with(
        sites={
            "a.org": {"setting": "changes", "base_mode": "block", "add": ["IR", "KP"], "remove": []},
            "b.org": {"setting": "changes", "base_mode": "block", "add": [], "remove": ["CN"]},
        }
    )
    assert countries.effective(cfg, "a.org")["list"] == ["CN", "IR", "KP", "RU"]
    assert countries.effective(cfg, "b.org")["list"] == ["RU"]


def test_global_changes_flow_to_inheriting_sites():
    sites = {
        "a.org": {"setting": "changes", "base_mode": "block", "add": ["IR"], "remove": []},
        "b.org": {"setting": "changes", "base_mode": "block", "add": [], "remove": ["CN"]},
        "c.org": {"setting": "own", "own_mode": "allow", "own_list": ["GB", "PK"]},
    }
    cfg = cfg_with(global_list=("CN", "RU", "KP"), sites=sites)  # KP added globally later
    assert countries.effective(cfg, "a.org")["list"] == ["CN", "IR", "KP", "RU"]
    assert countries.effective(cfg, "b.org")["list"] == ["KP", "RU"]  # keeps its CN exception
    assert countries.effective(cfg, "c.org") == {"mode": "allow", "list": ["GB", "PK"], "source": "site", "stale": False}
    assert countries.effective(cfg, "plain.org")["list"] == ["CN", "KP", "RU"]


def test_changes_go_stale_when_global_mode_flips():
    sites = {"a.org": {"setting": "changes", "base_mode": "block", "add": ["IR"], "remove": []}}
    cfg = cfg_with(global_mode="allow", global_list=("GB",), sites=sites)
    e = countries.effective(cfg, "a.org")
    assert e["stale"] and e["mode"] == "allow" and e["list"] == ["GB"]  # falls back to global, never "also allow IR"


def test_changes_when_global_is_off_and_removing_everything():
    cfg = cfg_with(
        global_mode="off",
        global_list=(),
        sites={"a.org": {"setting": "changes", "base_mode": "block", "add": ["CN"], "remove": []}},
    )
    assert countries.effective(cfg, "a.org")["mode"] == "block"
    cfg = cfg_with(
        global_list=("CN",), sites={"a.org": {"setting": "changes", "base_mode": "block", "add": [], "remove": ["CN"]}}
    )
    assert countries.effective(cfg, "a.org")["mode"] == "off"


def test_off_and_own():
    cfg = cfg_with(
        sites={"a.org": {"setting": "off"}, "b.org": {"setting": "own", "own_mode": "block", "own_list": ["br", "IN"]}}
    )
    assert countries.effective(cfg, "a.org")["mode"] == "off"
    assert countries.effective(cfg, "b.org")["list"] == ["BR", "IN"]
    assert countries.describe(countries.effective(cfg, "b.org"), {"BR": "Brazil"}) == "Blocks Brazil, IN"


SITES = {
    "a.org": {"domains": ["a.org", "www.a.org"]},
    "b.org": {"domains": ["b.org"]},
    "c.org": {"domains": ["c.org"]},
    "d.org": {"domains": ["d.org"]},
    "e.org": {"domains": ["e.org"]},
    "plain.org": {"domains": ["plain.org"]},
}


def test_generated_rules(ctx):
    cfg = cfg_with(
        sites={
            "a.org": {"setting": "changes", "base_mode": "block", "add": ["IR"], "remove": []},
            "b.org": {"setting": "changes", "base_mode": "block", "add": [], "remove": ["CN"]},
            "c.org": {"setting": "own", "own_mode": "allow", "own_list": ["GB", "PK"]},
            "d.org": {"setting": "off"},
            "e.org": {"setting": "own", "own_mode": "block", "own_list": ["CN", "IR", "RU"]},  # same list as a.org
        }
    )
    files = generator.generate(cfg, SITES, ctx)
    assert lint(files) == []
    pre = files["pre.conf"]
    # a.org and e.org share one list -> 3 lists (a/e, b, c); d.org is off; plain.org uses the global rule
    assert sorted(f for f in files if f.startswith("geo-")) == ["geo-1.txt", "geo-2.txt", "geo-3.txt"]
    assert pre.count("(site rule)") == 3 and "Country blocked (global rule)" in pre
    assert "setvar:tx.modsec_waf_geo=999" in pre  # d.org: no country rule
    assert pre.index('MODSEC_WAF_COUNTRY_END"') > pre.index("/.well-known/")  # exempt paths first
    assert pre.index("id:4105590") < pre.index("id:4105900")  # site rules before global
    allow_file = [f for f in files if f.startswith("geo-") and "192.168.0.0/16" in files[f]]
    assert len(allow_file) == 1 and "2.16.0.0/13" in files[allow_file[0]]  # allow-only: GB + private nets
    assert "plain.org" not in pre


def test_no_site_rules_when_everyone_follows_global(ctx):
    files = generator.generate(cfg_with(), SITES, ctx)
    assert "MODSEC_WAF_GEO" not in files["pre.conf"] and "id:4105900" in files["pre.conf"]
    assert not [f for f in files if f.startswith("geo-")]


def test_site_rule_without_global_rule(ctx):
    cfg = cfg_with(
        global_mode="off", global_list=(), sites={"a.org": {"setting": "own", "own_mode": "block", "own_list": ["CN"]}}
    )
    files = generator.generate(cfg, SITES, ctx)
    assert lint(files) == [] and "4105900" not in files["pre.conf"] and "geo-1.txt" in files and files["geo.txt"] == ""


def test_nothing_generated_when_all_off(ctx):
    cfg = cfg_with(global_mode="off", global_list=(), sites={"a.org": {"setting": "off"}})
    assert "COUNTRY" not in generator.generate(cfg, SITES, ctx)["pre.conf"]
