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
    assert cfg["country"]["exempt_paths"] == ["/.well-known/"]  # merged dict keeps default sub-keys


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
