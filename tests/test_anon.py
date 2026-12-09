# SPDX-License-Identifier: Apache-2.0
"""Anonymous networks (Tor / VPN / datacenter): list parsing, generated rules, log labels."""
import json

from openwaf import anon, collector, config, generator
from modsec_lint import lint

SITES = {"a.com": {"domains": ["a.com", "www.a.com"]}, "b.com": {"domains": ["b.com"]}}
FILES = {k: "/www/server/modsec_waf/anon/{}.txt".format(k) for k in ("tor", "vpn", "datacenter", "crawlers", "relay")}


def test_parsers():
    assert anon.parse("lines", "1.2.3.4\n# comment\n10.0.0.0/8 # dc\n\nbogus\n1.2.3.4/32\n") == ["1.2.3.4", "10.0.0.0/8"]
    g = json.dumps({"prefixes": [{"ipv4Prefix": "66.249.64.0/27"}, {"ipv6Prefix": "2001:4860:4801:10::/64"}, {"other": 1}]})
    assert anon.parse("google_json", g) == ["66.249.64.0/27", "2001:4860:4801:10::/64"]
    csv_ = "172.224.226.0/27,GB,GB-EN,London,\n172.224.226.32/31,GB,GB-SC,Aberdeen,\n2a02:26f7:b3c0:4000::/64,GB,,,\n"
    assert anon.parse("first_csv_column", csv_) == ["172.224.226.0/27", "172.224.226.32/31", "2a02:26f7:b3c0:4000::/64"]


def test_merge_keeps_coverage_and_shrinks():
    assert anon.merge(["10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24", "192.0.2.7", "192.0.2.7/32", "2001:db8::/33", "2001:db8:8000::/33"]) \
        == ["10.0.0.0/23", "192.0.2.7", "2001:db8::/32"]


def cfg_with(**anon_cfg):
    cfg = config.defaults()
    cfg["anon"].update(anon_cfg)
    return cfg


def test_rules_order_exemptions_and_actions(ctx):
    cfg = cfg_with(categories={"tor": "block", "vpn": "monitor", "datacenter": "block"}, paths=["/wp-login.php", "/checkout"],
                   exempt_sites=["b.com"], allow_crawlers=True, allow_relay=False, status=403)
    files = generator.generate(cfg, SITES, dict(ctx, anon_files=FILES))
    assert lint(files) == []
    pre = files["pre.conf"]
    i = lambda s: pre.index(s)  # noqa: E731
    assert i("MODSEC_WAF_ANON_BEGIN") < i("b\\\\.com") < i('"!@rx ^(?:\\\\/wp-login\\\\.php|\\\\/checkout)"') < i("crawlers.txt") < i("tor.txt") < i("vpn.txt") < i("datacenter.txt")
    assert "relay.txt" not in pre                                                  # relay exemption switched off
    tor = [l for l in pre.splitlines() if "tor.txt" in l][0]
    vpn = [l for l in pre.splitlines() if "vpn.txt" in l][0]
    assert "deny,status:403" in tor and "Anonymous network: Tor exit node" in tor
    assert ",pass,log" in vpn and "deny" not in vpn                                # monitor = log only


def test_missing_lists_and_off_are_skipped(ctx):
    cfg = cfg_with(categories={"tor": "block", "vpn": "off", "datacenter": "block"})
    pre = generator.generate(cfg, SITES, dict(ctx, anon_files={"tor": FILES["tor"]}))["pre.conf"]
    assert "tor.txt" in pre and "datacenter.txt" not in pre and "vpn.txt" not in pre
    assert "id:4107051" in pre
    dc_only = generator.generate(cfg_with(categories={"datacenter": "block"}), SITES, dict(ctx, anon_files=FILES))["pre.conf"]
    assert "id:4107053" in dc_only                                                  # ids are fixed per type
    assert "ANON" not in generator.generate(config.defaults(), SITES, dict(ctx, anon_files=FILES))["pre.conf"]


def test_blocked_attack_is_labelled_by_the_blocking_rule(events):
    """A SQL injection from a monitored VPN, blocked by the OWASP rules, is 'SQL injection' - not 'VPN'."""
    ev = next(e for e in events if e["expect_action"] == "blocked" and e["expect_category"] == "SQL injection")
    entry = json.loads(json.dumps(ev["entry"]))
    entry["audit_data"]["messages"].insert(0, 'Warning. IPmatchFromFile: "203.0.113.7" matched at REMOTE_ADDR. '
                                              '[file "/x/pre.conf"] [line "9"] [id "4107052"] [msg "Anonymous network: VPN network"] '
                                              '[severity "CRITICAL"] [tag "modsec_waf"] [tag "modsec_waf/anon-vpn"]')
    modes = {"_modes": {"global": "block", "hosts": {}}, "inbound_threshold": 5}
    act, cat = collector.classify(entry, modes)[:2]
    assert (act, cat) == ("blocked", "SQL injection")
    # and when the anon rule itself blocks, the label is the anonymous-network type
    entry2 = {"audit_data": {"action": {"intercepted": True, "phase": 1},
                             "messages": ['Access denied with code 403 (phase 1). IPmatchFromFile: "203.0.113.7" matched at REMOTE_ADDR. '
                                          '[file "/x/pre.conf"] [line "9"] [id "4107051"] [msg "Anonymous network: Tor exit node"] '
                                          '[severity "CRITICAL"] [tag "modsec_waf"] [tag "modsec_waf/anon-tor"]']},
              "request": {"headers": {"Host": "a.com"}}, "response": {"status": 403}}
    assert collector.classify(entry2, modes)[:2] == ("blocked", "Tor")
