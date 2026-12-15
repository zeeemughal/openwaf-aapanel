# SPDX-License-Identifier: Apache-2.0
import json
import os

from openwaf import config, paths


def test_defaults_are_safe():
    cfg = config.defaults()
    assert cfg["enabled"] is False and cfg["mode"] == "detect"
    assert cfg["rate_rules"][0]["enabled"] is False
    assert cfg["categories"]["leakage"] is False and cfg["categories"]["sqli"] is True


def test_merge_keeps_defaults_for_missing_keys():
    cfg = config.merge({"mode": "block", "country": {"mode": "block", "list": ["CN"]}})
    assert cfg["mode"] == "block" and cfg["paranoia"] == 1
    assert cfg["country"] == {"mode": "block", "list": ["CN"]}
    assert cfg["anon"]["categories"]["tor"] == "off"  # merged dict keeps default sub-keys
    assert cfg["network_exempt_paths"] == ["/.well-known/"]


def test_migrate_v10_cc_to_rate_rules(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(
        json.dumps(
            {
                "enabled": True,
                "cc": {"enabled": True, "limit": 300, "window": 45, "ban": 600, "status": 429, "skip_static": True},
                "sites": {"a.org": {"mode": "block", "cc_limit": 50}, "b.org": {"mode": "detect", "cc_limit": 0}},
            }
        )
    )
    cfg = config.load(str(p))
    assert "cc" not in cfg
    rules = cfg["rate_rules"]
    assert rules[0]["name"] == "All traffic" and rules[0]["enabled"] and rules[0]["limit"] == 300
    # 45 s is half-way between 30 and 60: snap to the shorter (more lenient) window
    assert rules[0]["window"] == 30 and rules[0]["penalty"] == 600 and rules[0]["count_static"] is False
    assert len(rules) == 2 and rules[1]["site"] == "a.org" and rules[1]["limit"] == 50
    assert all("cc_limit" not in s for s in cfg["sites"].values())
    saved = json.loads(p.read_text())  # migration is persisted once
    assert "cc" not in saved and "rate_rules" in saved


def test_save_is_atomic_and_private(tmp_path):
    p = tmp_path / "c.json"
    config.save({"x": 1}, str(p))
    assert json.loads(p.read_text()) == {"x": 1}
    assert oct(p.stat().st_mode & 0o777) == "0o600"


def test_migrate_v15_body_limit(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"enabled": True, "body_limit_mb": 12}))  # 1.5 default: bodies were only partly inspected
    cfg = config.load(str(p))
    assert cfg["body_limit_mb"] == config.LIMITS["body_limit_mb"][2] and cfg["body_nofiles_limit_mb"] == 1
    assert json.loads(p.read_text())["body_nofiles_limit_mb"] == 1  # persisted once
    p.write_text(json.dumps({"enabled": True, "body_limit_mb": 200}))  # a chosen limit is kept
    assert config.load(str(p))["body_limit_mb"] == 200
    p.write_text(json.dumps({"body_limit_mb": 12, "body_nofiles_limit_mb": 2}))  # already migrated: 12 is a choice
    assert config.load(str(p))["body_limit_mb"] == 12


def test_clamp_uses_limits():
    assert config.clamp("paranoia", "9") == 4 and config.clamp("paranoia", "x") == 1
    assert config.clamp("body_nofiles_limit_mb", "0") == 1 and config.clamp("deny_status", 200) == 400


def test_corrupt_settings_are_kept_not_silently_replaced(tmp_path, caplog):
    p = tmp_path / "config.json"
    p.write_text('{"enabled": true, "mode": "block"')  # truncated write
    with caplog.at_level("ERROR", logger="openwaf.config"):
        cfg = config.load(str(p))
    assert cfg == config.defaults()  # the WAF keeps working with defaults ...
    kept = [f for f in os.listdir(tmp_path) if f.startswith("config.json.corrupt-")]
    assert len(kept) == 1 and (tmp_path / kept[0]).read_text() == '{"enabled": true, "mode": "block"'  # ... evidence kept
    assert "unreadable" in caplog.text


def test_migrate_v14_to_v15_geo_source(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(paths.STATE_DIR)
    cfg = config.merge({"enabled": True})
    assert config.migrate(cfg, {"enabled": True}) is True and cfg["geo_source"] == "user"  # no database yet
    (tmp_path / "state/geo_version").write_text("2026-11")
    cfg = config.merge({"enabled": True})
    config.migrate(cfg, {"enabled": True})
    assert cfg["geo_source"] == "dbip"  # a DB-IP database is in use: keep it
    cfg = config.merge({"geo_source": "user"})
    config.migrate(cfg, {"geo_source": "user", "body_nofiles_limit_mb": 1})
    assert cfg["geo_source"] == "user"


def test_new_install_default_exempt_paths():
    cfg = config.load("/nonexistent/config.json")
    assert cfg["network_exempt_paths"] == ["/.well-known/"] and "exempt_paths" not in cfg["country"]


def test_migrate_v160_country_exempt_paths(tmp_path):
    """1.6.0 -> 1.6.1: country.exempt_paths becomes the shared network_exempt_paths; the old key is removed."""
    p = tmp_path / "config.json"

    def load(user):
        p.write_text(json.dumps(user))
        return config.load(str(p)), json.loads(p.read_text())

    # a 1.6.0 install with the default list keeps /.well-known/ (now also for Tor / VPN / datacenter)
    cfg, saved = load({"enabled": True, "country": {"mode": "allow", "list": ["GB"], "exempt_paths": ["/.well-known/"]}})
    assert cfg["network_exempt_paths"] == ["/.well-known/"] and "exempt_paths" not in cfg["country"]
    assert saved["network_exempt_paths"] == ["/.well-known/"] and "exempt_paths" not in saved["country"]  # persisted
    assert cfg["country"] == {"mode": "allow", "list": ["GB"]}
    # own entries are kept (normalised the way the rules always compared them); direct-IP blocking (on by default)
    # always exempted /.well-known/, so it stays exempt
    cfg, _ = load({"country": {"mode": "block", "list": ["CN"], "exempt_paths": ["/api/hook", "/x//y/", "/api/hook"]}})
    assert cfg["network_exempt_paths"] == ["/api/hook", "/x/y/", "/.well-known/"]
    # ... unless direct-IP blocking is off: an emptied list stays empty (and the overview warns)
    cfg, _ = load({"block_direct_ip": False, "country": {"mode": "block", "list": ["CN"], "exempt_paths": []}})
    assert cfg["network_exempt_paths"] == []
    # entries the panel refuses now are dropped and listed: a country-only "/" must not switch off the network and
    # bare-IP rules site-wide
    cfg, saved = load({"country": {"mode": "block", "list": ["CN"], "exempt_paths": ["/", "/a;b/", "/ok/"]}})
    assert cfg["network_exempt_paths"] == ["/ok/", "/.well-known/"] and cfg["exempt_paths_dropped"] == ["/", "/a;b/"]
    assert saved["exempt_paths_dropped"] == ["/", "/a;b/"]
    cfg, _ = load({"block_direct_ip": False, "country": {"mode": "block", "list": ["CN"], "exempt_paths": ["/"]}})
    assert cfg["network_exempt_paths"] == [] and cfg["exempt_paths_dropped"] == ["/"]
    # 1.6.0 install that never saved a country section: the old default applied
    cfg, _ = load({"enabled": True})
    assert cfg["network_exempt_paths"] == ["/.well-known/"]
    # already migrated: an explicit empty list is a choice and is kept; a stray old key is dropped
    cfg, saved = load({"network_exempt_paths": [], "country": {"mode": "off", "list": [], "exempt_paths": ["/x/"]}})
    assert cfg["network_exempt_paths"] == [] and "exempt_paths" not in saved["country"]
    done = {"geo_source": "user", "body_nofiles_limit_mb": 1, "network_exempt_paths": ["/a/"], "country": {"mode": "off"}}
    assert config.migrate(config.merge(done), done) is False  # nothing left to migrate
