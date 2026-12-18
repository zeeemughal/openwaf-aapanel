# SPDX-License-Identifier: Apache-2.0
"""The panel API layer (modsec_waf_main.py): argument checks, clamping, rule lists and save/apply/rollback.

The panel and Apache are mocked: panel.sites() returns the conftest SITES, engine.apply() records the settings it gets.
"""

import importlib
import os
import time

import pytest

import openwaf
from openwaf import config, engine, panel, paths, util

PKG = os.path.dirname(openwaf.__file__)


@pytest.fixture
def main(tmp_path, monkeypatch, sites):
    # same stamp _bind() computes: it binds the already imported package instead of re-importing it
    openwaf._loaded_stamp = max(os.path.getmtime(os.path.join(PKG, f)) for f in os.listdir(PKG) if f.endswith(".py"))
    mod = importlib.import_module("modsec_waf_main")
    for k, v in {
        "CONFIG_FILE": str(tmp_path / "config.json"),
        "STATE_DIR": str(tmp_path / "state"),
        "LOCK_FILE": str(tmp_path / "state/openwaf.lock"),
        "LOG_DIR": str(tmp_path / "logs"),
        "GEO_DIR": str(tmp_path / "geo"),
        "CONF_DIR": str(tmp_path / "conf"),
    }.items():
        monkeypatch.setattr(paths, k, v)
    applied = []
    state = {"apply_ok": True}

    def apply(cfg, sites_=None, lock_timeout=None):
        applied.append(config.merge(cfg))
        return {"status": True, "msg": "ok", "reloaded": False} if state["apply_ok"] else util.err("httpd -t failed")

    monkeypatch.setattr(engine, "apply", apply)
    monkeypatch.setattr(panel, "sites", lambda: sites)
    monkeypatch.setattr(panel, "write_log", lambda msg: None)
    obj = mod.modsec_waf_main()
    obj.applied, obj.state, obj.module = applied, state, mod
    return obj


def saved():
    return config.load()


def test_bind_rebinds_after_main_file_reload(main):
    mod = main.module
    assert mod.config is config
    mod.config = None  # what re-executing the main file does to the module-level names
    mod._bind()
    assert mod.config is not None and mod.err is not None


def test_set_site_checks(main):
    assert main.set_site({"site_name": "nope.org", "mode": "block"})["msg"] == "Unknown site"
    assert main.set_site({"site_name": "waftest.example.org", "mode": "weird"})["msg"] == "Invalid mode"
    r = main.set_site({"site_name": "waftest.example.org", "mode": "detect", "monitor_days": "5"})
    assert r["msg"] == "Invalid monitor period"
    assert main.set_site({"site_name": "waftest.example.org", "mode": "detect", "monitor_days": "7", "paranoia": "9"})["status"]
    sc = saved()["sites"]["waftest.example.org"]
    assert sc["mode"] == "detect" and sc["paranoia"] == 4 and abs(sc["monitor_until"] - (time.time() + 7 * 86400)) < 60
    main.set_site({"site_name": "waftest.example.org", "mode": "detect", "monitor_days": "keep"})
    assert saved()["sites"]["waftest.example.org"]["monitor_until"] == sc["monitor_until"]  # keep = same deadline
    main.set_site({"site_name": "waftest.example.org", "mode": "block", "monitor_days": "7"})
    assert "monitor_until" not in saved()["sites"]["waftest.example.org"]  # only Monitor has a deadline


def test_monitor_days_come_from_config(main):
    assert main.get_sites({})["monitor_days"] == [d for d in config.MONITOR_DAYS if d]


def test_set_global_clamps(main):
    r = main.set_global(
        {
            "mode": "block",
            "paranoia": "9",
            "inbound_threshold": "0",
            "body_limit_mb": "99999",
            "body_nofiles_limit_mb": "0",
            "deny_status": "200",
            "log_days": "1000",
            "log_max_mb": "1",
        }
    )
    assert r["status"], r
    c = saved()
    assert (c["paranoia"], c["inbound_threshold"], c["body_limit_mb"], c["body_nofiles_limit_mb"]) == (4, 1, 1024, 1)
    assert (c["deny_status"], c["log_days"], c["log_max_mb"]) == (400, 365, 50)
    assert main.set_global({"mode": "off"})["msg"] == "Invalid mode"
    assert main.set_global({"categories": "{not json"})["msg"] == "Invalid categories"
    limits = main.get_config({})["limits"]
    assert limits["body_nofiles_limit_mb"] == list(config.LIMITS["body_nofiles_limit_mb"])


def test_add_ip_good_bad_and_moving_between_lists(main):
    r = main.add_ip({"list_type": "block", "ips": "203.0.113.7, nope 198.51.100.0/24"})
    assert r["status"] and "ignored invalid: nope" in r["msg"]
    assert [x["ip"] for x in saved()["ip_block"]] == ["203.0.113.7", "198.51.100.0/24"]
    assert main.add_ip({"list_type": "block", "ips": "nope"})["status"] is False
    assert main.add_ip({"list_type": "weird", "ips": "203.0.113.8"})["msg"] == "Invalid list"
    main.add_ip({"list_type": "allow", "ips": "203.0.113.7"})  # moves it
    c = saved()
    assert [x["ip"] for x in c["ip_allow"]] == ["203.0.113.7"] and [x["ip"] for x in c["ip_block"]] == ["198.51.100.0/24"]
    main.add_ip({"list_type": "allow", "ips": "203.0.113.7"})
    assert len(saved()["ip_allow"]) == 1  # no duplicate


def rate(**kw):
    return dict(
        {
            "rule_name": "Login",
            "rule_path": "/wp-login.php",
            "match": "prefix",
            "methods": "POST",
            "window": "60",
            "limit": "20",
            "rule_action": "block",
        },
        **kw,
    )


def test_save_rate_rule(main):
    assert main.save_rate_rule(rate())["status"]
    rid = [r for r in saved()["rate_rules"] if r["name"] == "Login"][0]["id"]
    assert main.save_rate_rule(rate())["msg"] == "A rule with this name already exists"
    assert main.save_rate_rule(rate(rule_id=rid, limit="30"))["status"]  # editing keeps its name
    assert main.save_rate_rule(rate(rule_name="x", window="45"))["msg"].startswith("Window must be one of")
    assert main.save_rate_rule(rate(rule_name="x", limit="5"))["msg"] == "The limit must be at least 10 requests"
    assert main.save_rate_rule(rate(rule_name="x", methods="TRACE"))["msg"] == "Invalid HTTP method"
    assert main.save_rate_rule(rate(rule_name="x", site_name="nope.org"))["msg"] == "Unknown site"
    assert main.save_rate_rule(rate(rule_name="bad name!"))["status"] is False
    assert main.save_rate_rule(rate(rule_name="y", rule_id="bad id"))["msg"] == "Invalid rule id"
    assert main.toggle_rate_rule({"rule_id": rid, "enabled": "0"})["status"]
    assert [r for r in saved()["rate_rules"] if r["id"] == rid][0]["enabled"] is False
    assert main.toggle_rate_rule({"rule_id": "missing", "enabled": "1"})["msg"] == "Rule not found"
    assert main.del_rate_rule({"rule_id": rid})["status"] and all(r["id"] != rid for r in saved()["rate_rules"])


def test_rate_rule_cap(main):
    c = saved()
    c["rate_rules"] = [dict(config.DEFAULT_RATE_RULE, id=f"r{i}", name=f"R{i}") for i in range(50)]
    config.save(c)
    assert main.save_rate_rule(rate())["msg"] == "Maximum 50 rate rules"


def test_enabled_rate_rules_are_capped_and_keep_their_counter_store(main, monkeypatch):
    from openwaf import stats

    monkeypatch.setattr(stats, "recently_limited", lambda rules: [])
    c = saved()
    c["rate_rules"] = [dict(config.DEFAULT_RATE_RULE, id=f"r{i}", name=f"R{i}", enabled=i < 30) for i in range(40)]
    config.save(c)
    on = [r for r in saved()["rate_rules"] if r["enabled"]]
    assert len(on) == 30 and all(r["collection"] for r in on)
    msg = main.save_rate_rule(rate())["msg"]
    assert msg.startswith("At most 30 rate rules can be enabled")
    assert main.toggle_rate_rule({"rule_id": "r35", "enabled": "1"})["msg"].startswith("At most 30")
    assert main.save_rate_rule(rate(enabled="0"))["status"]  # a disabled rule can still be added
    before = {r["id"]: r.get("collection") for r in saved()["rate_rules"]}
    assert main.save_rate_rule(rate(rule_id="r3", rule_name="R3", limit="99"))["status"]  # edit
    after = {r["id"]: r.get("collection") for r in saved()["rate_rules"]}
    assert after["r3"] == before["r3"]
    assert main.toggle_rate_rule({"rule_id": "r3", "enabled": "0"})["status"]
    assert main.toggle_rate_rule({"rule_id": "r35", "enabled": "1"})["status"]
    assert [r for r in saved()["rate_rules"] if r["id"] == "r35"][0]["collection"] == before["r3"]
    d = main.get_rate_rules({})
    assert d["max_enabled"] == 30 and d["notice"] == [] and d["store_errors"] is None


def test_rate_notice_after_upgrade_is_shown_until_dismissed(main, monkeypatch):
    from openwaf import stats

    monkeypatch.setattr(stats, "recently_limited", lambda rules: [])
    with open(paths.CONFIG_FILE, "w") as f:  # a 1.7 config with more enabled rules than fit
        import json

        json.dump({"rate_rules": [dict(config.DEFAULT_RATE_RULE, id=f"r{i}", name=f"R{i}", enabled=True) for i in range(32)]}, f)
    d = main.get_rate_rules({})
    assert len(d["notice"]) == 2 and "R30" in d["notice"][0]
    assert sum(r["enabled"] for r in d["rules"]) == 30 and len(d["rules"]) == 32
    assert main.clear_rate_notice({})["status"] and main.get_rate_rules({})["notice"] == []


def access(**kw):
    return dict(
        {
            "rule_name": "Admin",
            "rule_action": "only",
            "site_name": "waftest.example.org",
            "rule_path": "/wp-admin/",
            "match": "prefix",
            "ips": "203.0.113.10",
        },
        **kw,
    )


def test_save_access_rule(main):
    assert main.save_access_rule(access())["status"]
    assert main.save_access_rule(access())["msg"] == "A rule with this name already exists"
    r = main.save_access_rule(access(rule_name="Everyone", site_name="", rule_path=""))
    assert "lock everyone else out" in r["msg"]  # 'only these IPs' everywhere is refused
    assert main.save_access_rule(access(rule_name="Block all", rule_action="block", site_name="", rule_path=""))["status"]
    assert main.save_access_rule(access(rule_name="x", ips="1.2.3.4 nope"))["msg"] == "Invalid IP / CIDR: nope"
    assert main.save_access_rule(access(rule_name="x", ips=""))["msg"].startswith("Enter at least one IP")
    assert main.save_access_rule(access(rule_name="x", rule_action="allow"))["msg"] == "Invalid action"
    assert main.save_access_rule(access(rule_name="x", rule_path="admin"))["status"] is False


def test_access_rule_cap(main):
    c = saved()
    c["access_rules"] = [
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
        for i in range(199)
    ]
    config.save(c)
    assert main.save_access_rule(access())["msg"] == "Maximum 199 access rules"


def test_save_apply_restores_old_config_when_apply_fails(main):
    main.add_ip({"list_type": "block", "ips": "203.0.113.7"})
    main.state["apply_ok"] = False
    r = main.add_ip({"list_type": "block", "ips": "203.0.113.8"})
    assert r["status"] is False and "httpd -t failed" in r["msg"]
    assert [x["ip"] for x in saved()["ip_block"]] == ["203.0.113.7"]  # the old settings are back on disk
    assert [x["ip"] for x in main.applied[-1]["ip_block"]] == ["203.0.113.7"]  # ... and applied again


def test_custom_rules_validation_and_rollback(main):
    os.makedirs(paths.CONF_DIR, exist_ok=True)
    assert main.save_custom_rules({"rules": 'CustomLog "|/bin/sh -c id" common'})["status"] is False
    ok_rule = 'SecRule ARGS "@contains x" "id:10001,phase:2,deny"\n'
    assert main.save_custom_rules({"rules": ok_rule})["status"]
    main.state["apply_ok"] = False
    assert main.save_custom_rules({"rules": ok_rule + "# changed\n"})["status"] is False
    assert util.read_text(paths.CONF_DIR + "/custom.conf") == ok_rule


def test_methods_that_change_settings_hold_the_lock(main, monkeypatch):
    """The lock is taken before config.load(), so it is already held (by this thread) when apply runs."""
    held = []
    orig = engine.apply

    def apply(cfg, *a, **kw):
        held.append(util.FileLock.get(paths.LOCK_FILE)._depth)
        return orig(cfg, *a, **kw)

    monkeypatch.setattr(engine, "apply", apply)
    main.add_ip({"list_type": "block", "ips": "203.0.113.9"})
    assert held == [1]
    assert util.FileLock.get(paths.LOCK_FILE)._depth == 0  # released afterwards


def test_network_exempt_paths_api(main):
    r = main.set_network_exempt_paths({"exempt_list": "/.well-known/\n/hooks/stripe\n"})
    assert r["status"] and saved()["network_exempt_paths"] == ["/.well-known/", "/hooks/stripe"]
    assert "Warning" not in r["msg"]
    assert main.applied[-1]["network_exempt_paths"] == ["/.well-known/", "/hooks/stripe"]
    for bad in ("/", "/x/../y", "nope", "/%2e%2e/"):
        assert main.set_network_exempt_paths({"exempt_list": bad})["status"] is False, bad
    assert saved()["network_exempt_paths"] == ["/.well-known/", "/hooks/stripe"]  # unchanged after a refused input
    # removing /.well-known/ while direct-IP blocking is on (default): saved, with the Let's Encrypt warning
    r = main.set_network_exempt_paths({"exempt_list": "/hooks/stripe"})
    assert r["status"] and "IP-address certificates" in r["msg"] and "direct IP blocking" in r["msg"]
    assert "Let's Encrypt" in (main.get_status({})["acme_warning"] or "")
    main.set_network_exempt_paths({"exempt_list": "/.well-known/acme-challenge/"})
    assert main.get_status({})["acme_warning"] is None


def test_saving_the_list_clears_the_migration_note(main):
    cfg = config.load()
    cfg["exempt_paths_dropped"] = ["/"]
    config.save(cfg)
    assert main.get_status({})["exempt_paths_dropped"] == ["/"]
    assert main.set_network_exempt_paths({"exempt_list": "/.well-known/"})["status"]
    assert main.get_status({})["exempt_paths_dropped"] == [] and "exempt_paths_dropped" not in saved()


def test_set_country_ignores_the_old_exempt_paths_parameter(main):
    """A UI cached from 1.6.0 still sends exempt_paths with set_country: it must not bring the old key back."""
    os.makedirs(paths.GEO_DIR + "/cc", exist_ok=True)
    r = main.set_country({"mode": "block", "codes": "CN", "exempt_paths": "/x/"})
    assert r["status"]
    cfg = saved()
    assert cfg["country"] == {"mode": "block", "list": ["CN"]} and cfg["network_exempt_paths"] == ["/.well-known/"]
