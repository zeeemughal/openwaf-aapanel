# SPDX-License-Identifier: Apache-2.0
"""Watchdog decisions with the Apache/engine side mocked out."""

import json

import pytest

from openwaf import VERSION, config, engine, panel, paths, watchdog


@pytest.fixture
def env(tmp_path, monkeypatch):
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(paths, "STATE_DIR", str(state))
    monkeypatch.setattr(paths, "ENGINE_STATE", str(state / "engine.json"))
    inc = tmp_path / "0.openwaf.conf"
    monkeypatch.setattr(paths, "INCLUDE_FILE", str(inc))
    w = {
        "apache": True,
        "module": True,
        "sig": "A",
        "built": "A",
        "configtest": True,
        "installer": False,
        "building": False,
        "applied": 0,
        "detached": 0,
        "rebuilds": 0,
        "enabled": True,
    }
    monkeypatch.setattr(config, "load", lambda: dict(config.defaults(), enabled=w["enabled"]))
    monkeypatch.setattr(engine, "apache_installed", lambda: w["apache"])
    monkeypatch.setattr(engine, "module_installed", lambda: w["module"])
    monkeypatch.setattr(engine, "httpd_signature", lambda: w["sig"])
    monkeypatch.setattr(engine, "read_state", lambda name: w["built"] if name == "httpd_sig_built" else "")
    monkeypatch.setattr(engine, "configtest", lambda: (w["configtest"], ""))
    monkeypatch.setattr(engine, "build_running", lambda: w["building"])
    monkeypatch.setattr(watchdog, "panel_installer_running", lambda: w["installer"])
    monkeypatch.setattr(panel, "write_log", lambda msg: None)
    w["sites"] = {"a.org": {"domains": ["a.org"]}}
    monkeypatch.setattr(panel, "sites", lambda: w["sites"])

    def apply(cfg):
        w["applied"] += 1
        inc.write_text("x")
        return {"status": True}

    def detach():
        w["detached"] += 1
        if inc.exists():
            inc.unlink()
        return True

    def rebuild(st, now):
        w["rebuilds"] += 1
        st["last_rebuild"] = now

    monkeypatch.setattr(engine, "apply", apply)
    monkeypatch.setattr(engine, "detach", detach)
    monkeypatch.setattr(watchdog, "_start_rebuild", rebuild)
    inc.write_text("x")
    w["inc"] = inc
    (state / "engine.json").write_text(json.dumps({"applied_version": VERSION}))  # already applied by this version
    return w


def test_healthy_does_nothing(env):
    st = watchdog.run(now=1000)
    assert st.get("problem") is None and env["applied"] == 0 and env["rebuilds"] == 0


def test_module_missing_rebuilds_once_then_throttles(env):
    env["module"] = False
    st = watchdog.run(now=1000)
    assert st["problem"] == "module_missing" and env["rebuilds"] == 1
    watchdog.run(now=1060)
    assert env["rebuilds"] == 1  # same problem: no new attempt within 30 min
    watchdog.run(now=1000 + watchdog.REBUILD_EVERY + 5)
    assert env["rebuilds"] == 2


def test_recovery_reapplies_and_clears(env):
    env["module"] = False
    watchdog.run(now=1000)
    env["module"] = True
    st = watchdog.run(now=1100)
    assert st["problem"] is None and env["applied"] == 1 and st["recovered"] == 1100


def test_incompatible_module_detaches_and_rebuilds(env):
    env["sig"], env["configtest"] = "B", False
    st = watchdog.run(now=1000)
    assert st["problem"] == "detached" and env["detached"] == 1 and env["rebuilds"] == 1
    assert not env["inc"].exists()


def test_compatible_upgrade_rebuilds_without_detaching(env):
    env["sig"] = "B"
    st = watchdog.run(now=1000)
    assert st["problem"] == "apache_changed" and env["detached"] == 0 and env["rebuilds"] == 1


def test_waits_for_aapanel_installer(env):
    env["module"], env["installer"] = False, True
    st = watchdog.run(now=1000)
    assert env["rebuilds"] == 0 and st.get("problem") is None


def test_disabled_waf_is_left_alone(env):
    env["enabled"], env["module"] = False, False
    st = watchdog.run(now=1000)
    assert st.get("problem") is None and env["rebuilds"] == 0


def test_include_missing_while_enabled_is_reapplied(env):
    env["inc"].unlink()
    watchdog.run(now=1000)
    assert env["applied"] == 1 and env["inc"].exists()


def test_auto_rebuild_off(env, monkeypatch):
    monkeypatch.setattr(config, "load", lambda: dict(config.defaults(), enabled=True, auto_rebuild=False))
    env["module"] = False
    st = watchdog.run(now=1000)
    assert st["problem"] == "module_missing" and env["rebuilds"] == 0


def test_site_or_domain_change_reapplies(env):
    watchdog.run(now=1000)  # first run only records the site list
    assert env["applied"] == 0
    env["sites"] = {"a.org": {"domains": ["a.org", "www.a.org"]}}
    watchdog.run(now=1060)
    assert env["applied"] == 1
    watchdog.run(now=1120)
    assert env["applied"] == 1  # unchanged -> nothing to do
    env["sites"] = dict(env["sites"], **{"b.org": {"domains": ["b.org"]}})
    watchdog.run(now=1180)
    assert env["applied"] == 2


def test_monitor_deadline_switches_to_protection(env, monkeypatch):
    cfg = dict(config.defaults(), enabled=True, mode="detect", monitor_until=900)
    saved = []
    monkeypatch.setattr(config, "load", lambda: cfg)
    monkeypatch.setattr(config, "save", lambda c: saved.append(c["mode"]))
    st = watchdog.run(now=1000)
    assert saved == ["block"] and env["applied"] >= 1 and st["monitor_switched"]["what"] == ["global"]


def test_plugin_upgrade_reapplies_once(env):
    """An upgrade only replaces the plugin files: the watchdog regenerates the rules once with the new generator
    (e.g. 1.6.1's exempt paths for the Tor / VPN / datacenter rules), not only at the next settings change."""
    with open(paths.ENGINE_STATE, "w") as f:
        json.dump({"applied_version": "1.6.0"}, f)
    st = watchdog.run(now=1000)
    assert env["applied"] == 1 and st["applied_version"] == VERSION
    watchdog.run(now=1060)
    assert env["applied"] == 1  # once
    env["enabled"] = False
    with open(paths.ENGINE_STATE, "w") as f:
        json.dump({}, f)
    watchdog.run(now=1120)
    assert env["applied"] == 1  # WAF off: nothing to regenerate
