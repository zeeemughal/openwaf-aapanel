# SPDX-License-Identifier: Apache-2.0
"""Access rules (IP rules per site / path), Monitor-until and per-site anomaly threshold."""

import re

from openwaf import collector, config, generator, validate
from modsec_lint import lint


def rule(name, action, ips, site="", path="", match="prefix", enabled=True):
    return {
        "id": name.replace(" ", ""),
        "name": name,
        "enabled": enabled,
        "site": site,
        "path": path,
        "match": match,
        "ips": ips,
        "action": action,
        "status": 403,
    }


def test_access_rules_generation_and_order(sites, ctx):
    cfg = config.defaults()
    cfg["ip_allow"] = [{"ip": "198.51.100.1"}]
    cfg["url_allow"] = [{"id": "u", "url": "/api/health", "match": "prefix", "site": ""}]
    cfg["sites"] = {"second.example.org": {"mode": "off"}}
    cfg["access_rules"] = [
        rule("Trust office", "trust", ["203.0.113.0/24"], site="waftest.example.org"),
        rule("API lock", "only", ["203.0.113.10", "2001:db8::/32"], site="waftest.example.org", path="/api/"),
        rule("Shop block", "block", ["192.0.2.7"], site="second.example.org"),
        rule("Disabled", "block", ["192.0.2.9"], enabled=False),
    ]
    files = generator.generate(cfg, sites, ctx)
    assert lint(files) == []
    pre = files["pre.conf"]
    i_global_allow = pre.index("id:4100100")
    i_block, i_only, i_trust = pre.index("Shop block"), pre.index("API lock"), pre.index("id:4106015")
    i_url_allow, i_site_off = pre.index("id:4102001"), pre.index("id:4101001")
    assert (
        i_global_allow < i_block < i_only < i_trust < i_url_allow < i_site_off
    )  # global trusted wins; access before URL allow / Off
    assert files["access-2.txt"] == "203.0.113.10\n2001:db8::/32\n"
    assert '"!@ipMatchFromFile /www/server/modsec_waf/conf/access-2.txt"' in pre  # only-these-IPs = deny others
    assert "Access rule [API lock]: IP not allowed" in pre and "Access rule [Shop block]: IP blocked" in pre
    assert "192.0.2.9" not in "".join(files.values())  # disabled rule not generated
    lines = pre.splitlines()
    k = [i for i, ln in enumerate(lines) if "id:4106015" in ln][0]
    assert "allow,nolog" in lines[k] and "ctl:" not in lines[k]  # disruptive on the chain starter
    assert lines[k + 1].strip().startswith("SecRule REMOTE_ADDR") and "ctl:ruleEngine=Off" in lines[k + 1]  # side effect last


def test_access_rule_for_unknown_site_is_skipped(sites, ctx):
    cfg = config.defaults()
    cfg["access_rules"] = [rule("Gone", "block", ["192.0.2.1"], site="deleted.com")]
    assert "Access rule" not in generator.generate(cfg, sites, ctx)["pre.conf"]


def test_parse_ips():
    assert validate.parse_ips("1.2.3.4, 10.0.0.0/8 1.2.3.4/32\n2001:db8::1") == (["1.2.3.4", "10.0.0.0/8", "2001:db8::1"], [])
    assert validate.parse_ips("1.2.3.4 nope 999.1.1.1")[1] == ["nope", "999.1.1.1"]


def test_per_site_threshold(sites, ctx, events):
    cfg = config.defaults()
    cfg["sites"] = {"waftest.example.org": {"mode": "block", "inbound_threshold": 15}}
    pre = generator.generate(cfg, sites, ctx)["pre.conf"]
    assert "setvar:tx.inbound_anomaly_score_threshold=15" in pre
    assert pre.index("setvar:tx.inbound_anomaly_score_threshold=15") < pre.index("id:4100002")  # monitor mode still wins
    modes = generator.site_modes(cfg, sites)
    assert modes["thresholds"] == {"waftest.example.org": 15, "www.waftest.example.org": 15}
    # the collector uses the site's threshold: a score-10 request on that site is not "let through"
    ev = next(e for e in events if e["expect_action"] == "monitored" and e["expect_category"] == "Local file inclusion")
    entry = dict(ev["entry"], request=dict(ev["entry"]["request"], headers={"Host": "waftest.example.org"}))
    c = {"_modes": {"global": "detect", "hosts": {}, "thresholds": {"waftest.example.org": 50}}, "inbound_threshold": 5}
    assert collector.classify(entry, c)[0] == "logged"
    c["_modes"]["thresholds"] = {}
    assert collector.classify(entry, c)[0] == "monitored"


def test_monitor_until_expiry():
    cfg = config.merge(
        {
            "mode": "detect",
            "monitor_until": 1000,
            "sites": {
                "a.com": {"mode": "detect", "monitor_until": 2000},
                "b.com": {"mode": "detect"},
                "c.com": {"mode": "block", "monitor_until": 500},
            },
        }
    )
    assert config.expire_monitors(cfg, 900) == []
    assert config.expire_monitors(cfg, 1500) == ["global"] and cfg["mode"] == "block" and cfg["monitor_until"] == 0
    assert "monitor_until" not in cfg["sites"]["c.com"]  # stale deadline on a non-monitor site is cleared
    assert config.expire_monitors(cfg, 2500) == ["a.com"] and cfg["sites"]["a.com"]["mode"] == "block"
    assert cfg["sites"]["b.com"]["mode"] == "detect"  # no deadline = monitor until changed


def test_direct_ip_rule_default_on_and_placement(sites, ctx):
    cfg = config.defaults()
    assert cfg["block_direct_ip"] is True
    cfg["ip_allow"] = [{"ip": "198.51.100.1"}]
    cfg["url_allow"] = [{"id": "u", "url": "/x", "match": "prefix", "site": ""}]
    cfg["access_rules"] = [rule("Shop block", "block", ["192.0.2.7"], site="second.example.org")]
    files = generator.generate(cfg, sites, ctx)
    assert lint(files) == []
    pre = files["pre.conf"]
    assert pre.index("id:4100100") < pre.index("Shop block") < pre.index("id:4100122") < pre.index("id:4102001")
    assert '"@ipMatch 127.0.0.1,::1"' in pre and "Direct IP access: no Host header" in pre
    rx = re.search(r'REQUEST_HEADERS:Host "@rx (.+?)" "id:4100123', pre).group(1).replace("\\\\", "\\")
    for host, hit in [
        ("203.0.113.5", True),
        ("203.0.113.5:8080", True),
        ("203.0.113.5.", True),  # trailing dot: the same host
        ("203.0.113.5.:443", True),
        ("3405803781", True),  # 203.0.113.5 as one number
        ("0xcb007105", True),  # ... in hex (t:lowercase makes 0XCB.. match too)
        ("0xcb.0.0x71.5", True),
        ("0313.0.0161.05", True),  # octal
        ("203.29189", True),  # short form a.b
        ("127.1", True),
        ("[2001:db8::1]", True),
        ("[2001:db8::1]:443", True),
        ("[fe80::1%25eth0]", True),
        ("", True),
        ("example.com", False),
        ("example.com.", False),
        ("www.example.com:443", False),
        ("1.2.3.example.com", False),
        ("203.0.113.5.nip.io", False),
        ("0x.example", False),
        ("cafe.beef", False),
        ("a1.b2", False),
    ]:
        assert bool(re.match(rx, host)) == hit, host


def test_direct_ip_rule_can_be_turned_off(sites, ctx):
    cfg = config.defaults()
    cfg["block_direct_ip"] = False
    assert "DIRECTIP" not in generator.generate(cfg, sites, ctx)["pre.conf"]
