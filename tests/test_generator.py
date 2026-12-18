# SPDX-License-Identifier: Apache-2.0
import re

import pytest

from openwaf import config, generator, ids, rules
from modsec_lint import lint


def full_cfg():
    cfg = config.defaults()
    cfg.update(
        {
            "enabled": True,
            "mode": "block",
            "deny_status": 406,
            "ip_allow": [{"ip": "198.51.100.0/24"}],
            "ip_block": [{"ip": "203.0.113.9"}, {"ip": "2001:db8::/32"}],
            "url_allow": [
                {"id": "u1", "url": "/healthz", "match": "exact", "site": ""},
                {"id": "u2", "url": "/admin/", "match": "prefix", "site": "waftest.example.org"},
            ],
            "country": {"mode": "allow", "list": ["GB", "PK"]},
            "exclusions": [
                {
                    "id": "x1",
                    "rules": ["942100", "941100-941999"],
                    "target": "ARGS:comment",
                    "url": "/t.php",
                    "match": "exact",
                    "site": "waftest.example.org",
                },
                {
                    "id": "x2",
                    "rules": ["tag:attack-sqli"],
                    "target": "",
                    "url": "",
                    "match": "prefix",
                    "site": "second.example.org",
                },
                {"id": "x3", "rules": ["920350"], "target": "", "url": "", "match": "prefix", "site": ""},
                {
                    "id": "x4",
                    "rules": ["tag:attack-xss"],
                    "target": "REQUEST_COOKIES:pref",
                    "url": "",
                    "match": "prefix",
                    "site": "",
                },
            ],
            "sites": {
                "waftest.example.org": {"mode": "block", "paranoia": 2},
                "second.example.org": {"mode": "detect"},
                "gone.example.org": {"mode": "off"},
            },
            "rate_rules": [
                dict(config.DEFAULT_RATE_RULE, enabled=True),
                {
                    "id": "login1",
                    "name": "Login brute force",
                    "enabled": True,
                    "site": "",
                    "match": "regex",
                    "path": "^/(?:wp-login\\.php|.*log-?in.*)",
                    "methods": ["POST"],
                    "count_static": False,
                    "limit": 20,
                    "window": 300,
                    "action": "block",
                    "penalty": 900,
                    "status": 429,
                },
                {
                    "id": "api2",
                    "name": "API (count)",
                    "enabled": True,
                    "site": "second.example.org",
                    "match": "prefix",
                    "path": "/api/",
                    "methods": [],
                    "count_static": True,
                    "limit": 300,
                    "window": 60,
                    "action": "count",
                    "penalty": 600,
                    "status": 429,
                },
                {
                    "id": "off3",
                    "name": "Disabled",
                    "enabled": False,
                    "site": "",
                    "match": "",
                    "path": "",
                    "methods": [],
                    "count_static": False,
                    "limit": 10,
                    "window": 10,
                    "action": "block",
                    "penalty": 0,
                    "status": 429,
                },
            ],
        }
    )
    return cfg


def test_full_config_is_well_formed(sites, ctx):
    files = generator.generate(full_cfg(), sites, ctx)
    assert set(files) >= {
        "main.conf",
        "crs-setup.conf",
        "pre.conf",
        "post.conf",
        "custom.conf",
        "ip_allow.txt",
        "ip_block.txt",
        "geo.txt",
    }
    assert lint(files) == []


def test_defaults_are_well_formed(sites, ctx):
    files = generator.generate(config.defaults(), sites, ctx)
    assert lint(files) == []
    assert "4100110" not in files["pre.conf"] and "MODSEC_WAF_RATE" not in files["pre.conf"]


def test_ids_stay_in_reserved_range(sites, ctx):
    files = generator.generate(full_cfg(), sites, ctx)
    ids = [int(i) for i in re.findall(r"\bid:(\d+)", files["pre.conf"])]
    assert ids and all(4100000 <= i <= 4199999 for i in ids)


def test_monitor_mode_raises_thresholds_and_skips_body_error_block(sites, ctx):
    cfg = config.defaults()
    files = generator.generate(cfg, sites, ctx)
    assert "setvar:tx.modsec_waf_monitor=1" in files["pre.conf"]
    assert 'SecRule TX:MODSEC_WAF_MONITOR "!@eq 1"' in files["main.conf"]


def test_site_modes_and_paranoia(sites, ctx):
    pre = generator.generate(full_cfg(), sites, ctx)["pre.conf"]
    assert "setvar:tx.modsec_waf_monitor=1" in pre and "setvar:tx.blocking_paranoia_level=2" in pre
    assert "gone.example.org" not in pre  # settings for sites that no longer exist are ignored
    assert r"^(?:waftest\\.example\\.org|www\\.waftest\\.example\\.org)$" in pre


def test_lists_and_country(sites, ctx):
    files = generator.generate(full_cfg(), sites, ctx)
    assert files["ip_block.txt"] == "203.0.113.9\n2001:db8::/32\n"
    geo = files["geo.txt"].split()
    assert "2.16.0.0/13" in geo and "39.32.0.0/11" in geo and "192.168.0.0/16" in geo  # allow mode adds private nets
    assert "!@ipMatchFromFile" in files["pre.conf"] and "skipAfter:MODSEC_WAF_COUNTRY_END" in files["pre.conf"]


def test_deny_status_applied_to_crs(sites, ctx):
    post = generator.generate(full_cfg(), sites, ctx)["post.conf"]
    assert 'SecRuleUpdateActionById 949110 "status:406"' in post


def test_exclusions(sites, ctx):
    files = generator.generate(full_cfg(), sites, ctx)
    pre, post = files["pre.conf"], files["post.conf"]
    assert "ctl:ruleRemoveTargetById=942100;ARGS:comment" in pre and "ctl:ruleRemoveTargetById=941100-941999;ARGS:comment" in pre
    assert "ctl:ruleRemoveByTag=attack-sqli" in pre
    assert "SecRuleRemoveById 920350" in post
    assert 'SecRuleUpdateTargetByTag "attack-xss" "!REQUEST_COOKIES:pref"' in post


def test_rate_rules(sites, ctx):
    pre = generator.generate(full_cfg(), sites, ctx)["pre.conf"]
    assert pre.count("Rate limit exceeded [") == 3  # disabled rule not generated
    by_id = {r["id"]: r for r in full_cfg()["rate_rules"]}
    login, api = rules.rate_key(by_id["login1"]), rules.rate_key(by_id["api2"])
    assert re.search(rf"expirevar:\w+\.{login}=900,setenv:MODSEC_WAF_RETRY=900", pre)  # the ban
    assert "@within POST" in pre
    assert "ctl:auditEngine=Off" in pre  # repeat hits are not audit-logged
    count_rule = [ln for ln in pre.splitlines() if "Rate limit exceeded [API (count)]" in ln][0]
    assert ",pass," in count_rule and "deny" not in count_rule
    assert not re.search(rf"expirevar:\w+\.{api}=(?!60\b)", pre)  # count rules never ban
    assert "initcol:ip=" not in pre and "IP:" not in pre  # the 1.7 shared record is not used any more


def test_escaping_of_hostile_values(sites, ctx):
    cfg = config.defaults()
    cfg["url_allow"] = [
        {"id": "e", "url": "/a\"b'c", "match": "prefix", "site": ""}
    ]  # validation would reject; generator still escapes
    cfg["rate_rules"] = [dict(config.DEFAULT_RATE_RULE, enabled=True, name="x'y\"z")]
    files = generator.generate(cfg, sites, ctx)
    assert lint(files) == []


def test_custom_rules_and_crs_files(sites, ctx):
    ctx = dict(
        ctx, custom_rules="# mine\n", crs_files={"REQUEST-901-INITIALIZATION.conf", "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"}
    )
    files = generator.generate(config.defaults(), sites, ctx)
    assert files["custom.conf"] == "# mine\n"
    includes = [ln for ln in files["main.conf"].splitlines() if "/crs/current/rules/" in ln]
    assert len(includes) == 2  # only files that exist are included


def test_disabled_category_not_included(sites, ctx):
    cfg = config.defaults()
    cfg["categories"]["sqli"] = False
    main = generator.generate(cfg, sites, ctx)["main.conf"]
    assert "942-APPLICATION-ATTACK-SQLI" not in main and "941-APPLICATION-ATTACK-XSS" in main


def test_include_file_is_guarded():
    inc = generator.include_conf("/www/server/apache/modules/mod_security2.so", "/www/server/modsec_waf/conf")
    assert "<IfFile /www/server/apache/modules/mod_security2.so>" in inc and "<IfModule security2_module>" in inc


def test_site_modes_map(sites):
    m = generator.site_modes(full_cfg(), sites)
    assert m["global"] == "block" and m["hosts"]["second.example.org"] == "detect"
    assert m["hosts"]["www.waftest.example.org"] == "block"


def test_oversized_bodies_are_rejected_not_partly_inspected(sites, ctx):
    """ProcessPartial let an attack hide behind >1 MB of padding; bodies over a limit must be rejected (413)."""
    main = generator.generate(config.defaults(), sites, ctx)["main.conf"]
    assert "SecRequestBodyLimitAction Reject" in main and "ProcessPartial" not in main.split("SecResponseBody")[0]
    assert "SecRequestBodyNoFilesLimit 1048576" in main and "SecRequestBodyLimit 67108864" in main
    cfg = dict(config.defaults(), body_limit_mb=2, body_nofiles_limit_mb=8)
    main = generator.generate(cfg, sites, ctx)["main.conf"]
    assert "SecRequestBodyLimit 2097152" in main and "SecRequestBodyNoFilesLimit 2097152" in main  # never above the total


@pytest.mark.parametrize(
    "raw,want",
    [
        ("/wp-admin/", "/wp-admin/"),
        ("/%77p-admin/", "/wp-admin/"),
        ("//wp-admin//", "/wp-admin/"),
        ("/x/../wp-admin", "/wp-admin"),
        ("/./a/./b", "/a/b"),
        ("/../a", "/a"),
        ("/a+b", "/a b"),  # t:urlDecodeUni turns + into a space: the operand must match what the rule compares
        ("/", "/"),
    ],
)
def test_norm_path(raw, want):
    assert generator.norm_path(raw) == want


def test_path_rules_decode_and_normalise(sites, ctx):
    """Every REQUEST_FILENAME match decodes + normalises; deny/limit/scope rules also ignore case, exemptions do not."""
    pre = generator.generate(full_cfg(), sites, ctx)["pre.conf"]
    for line in pre.splitlines():
        if "SecRule REQUEST_FILENAME" in line:
            assert "t:urlDecodeUni,t:normalizePath" in line, line
    allow = [ln for ln in pre.splitlines() if "id:4102001" in ln][0]
    assert "t:lowercase" not in allow  # an exemption stays exact
    cfg = full_cfg()
    cfg["access_rules"] = [
        {
            "id": "a",
            "name": "Admin",
            "enabled": True,
            "site": "",
            "path": "/WP-Admin/",
            "match": "prefix",
            "ips": ["192.0.2.1"],
            "action": "only",
            "status": 403,
        },
        {
            "id": "b",
            "name": "Rx",
            "enabled": True,
            "site": "",
            "path": "^/Api/\\D",
            "match": "regex",
            "ips": ["192.0.2.1"],
            "action": "block",
            "status": 403,
        },
    ]
    cfg["anon"].update(categories={"tor": "block"}, paths=["/Checkout"])
    pre = generator.generate(cfg, sites, dict(ctx, anon_files={"tor": "/x/tor.txt"}))["pre.conf"]
    admin = [ln for ln in pre.splitlines() if "Access rule [Admin]" in ln][0]
    assert '"@beginsWith /wp-admin/"' in admin and "t:normalizePath,t:lowercase" in admin
    rx = [ln for ln in pre.splitlines() if "Access rule [Rx]" in ln][0]
    assert "^/Api/\\\\D" in rx and "t:lowercase" not in rx  # a user regex is never lowercased
    scope = [ln for ln in pre.splitlines() if "skipAfter:MODSEC_WAF_ANON_END" in ln and "!@rx" in ln][0]
    assert "\\\\/checkout" in scope and "t:lowercase" in scope


def test_rate_static_skip_only_for_get_head_without_path_info(sites, ctx):
    pre = generator.generate(full_cfg(), sites, ctx)["pre.conf"]
    lines = pre.splitlines()
    k = [i for i, ln in enumerate(lines) if "id:4104003" in ln][0]
    assert '"@rx ^(?:GET|HEAD)$"' in lines[k]
    assert generator.STATIC_RX in lines[k + 1] and generator.SCRIPT_SEGMENT_RX in lines[k + 2]
    assert "setvar:tx.modsec_waf_static=1" in lines[k + 2]  # side effect on the last link
    key = rules.rate_key(next(r for r in full_cfg()["rate_rules"] if r["id"] == "login1"))
    login = [ln for ln in lines if f"setvar:tx.{key}=1" in ln][0]
    assert 'TX:MODSEC_WAF_STATIC "!@eq 1"' in login
    script = re.compile(generator.SCRIPT_SEGMENT_RX)
    static = re.compile(generator.STATIC_RX)
    for path, is_static in [
        ("/style.css", True),
        ("/wp-login.php/x.css", False),
        ("/index.php/a/b.js", False),
        ("/img/logo.png", True),
        ("/wp-login.php", False),
    ]:
        assert (bool(static.search(path)) and not script.search(path)) == is_static, path
    cfg = full_cfg()
    for r in cfg["rate_rules"]:
        r["count_static"] = True
    assert "id:4104003" not in generator.generate(cfg, sites, ctx)["pre.conf"]  # not needed when every rule counts all


def test_rule_id_ranges():
    assert ids.rule_id("url_allow", 1) == 4102001
    with pytest.raises(ValueError, match="URL allowlist"):
        ids.rule_id("url_allow", 1000)  # would run into the exclusions' ids
    names = list(ids.RANGES)
    spans = sorted((r.first, r.last, n) for n, r in ids.RANGES.items())
    assert all(a[1] < b[0] for a, b in zip(spans, spans[1:])), "ranges overlap"
    assert all(ids.PLUGIN_RANGE[0] <= r.first <= r.last <= ids.PLUGIN_RANGE[1] for r in ids.RANGES.values())
    assert len(names) == len(set(names))


def test_too_many_rules_is_an_error_not_silent_truncation(sites, ctx):
    cfg = config.defaults()
    cfg["rate_rules"] = [dict(config.DEFAULT_RATE_RULE, id=f"r{i}", name=f"R{i}", enabled=True) for i in range(31)]
    with pytest.raises(ValueError, match="30 rate rules"):
        generator.generate(cfg, sites, ctx)
    cfg = config.defaults()
    cfg["access_rules"] = [
        {
            "id": f"a{i}",
            "name": f"A{i}",
            "enabled": True,
            "site": "",
            "path": "/x",
            "match": "prefix",
            "ips": ["192.0.2.1"],
            "action": "block",
            "status": 403,
        }
        for i in range(200)
    ]
    with pytest.raises(ValueError, match="199 access rules"):
        generator.generate(cfg, sites, ctx)


def test_multipart_empty_file_name_is_logged_only(sites, ctx):
    pre = generator.generate(config.defaults(), sites, ctx)["pre.conf"]
    rules = [ln for ln in pre.splitlines() if "id:410013" in ln and "phase:2" in ln]
    assert [re.search(r"id:(\d+)", r).group(1) for r in rules] == ["4100130", "4100131", "4100132", "4100133"]
    assert not any("deny" in r or "block" in r or "drop" in r for r in rules)  # detection only
    last = rules[-1]
    assert 'SecRule TX:MODSEC_WAF_MP_DATA "@gt %{tx.modsec_waf_mp_named}"' in last
    # only the plugin's own counters reach the log: never a part name, file name or other request text
    assert set(re.findall(r"%\{([^}]+)\}", last)) == {"tx.modsec_waf_mp_named", "tx.modsec_waf_mp_data"}
    assert "MATCHED_VAR" not in "\n".join(rules)
    assert "tag:'modsec_waf/multipart'" in last


def test_multipart_rule_ids_are_reserved():
    assert ids.range_of(4100133) == "multipart"
    assert ids.rule_id("multipart", 133) == 4100133
    with pytest.raises(ValueError):
        ids.rule_id("multipart", 134)
