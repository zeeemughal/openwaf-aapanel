# SPDX-License-Identifier: Apache-2.0
"""1.7: one-click field exclusion (tuning.py), the combined daily list update (lists.py), Monitor without end date."""

import importlib
import json
import os
import time

import pytest

import openwaf
from openwaf import anon, collector, config, engine, geo, lists, panel, paths, tuning, util
from modsec_lint import lint

from test_events_v17 import MODES, VPN, XSS1, XSS2, entry, msg


@pytest.fixture
def db_path(tmp_path, monkeypatch):
    path = str(tmp_path / "t.db")
    monkeypatch.setattr(paths, "DB_FILE", path)
    db = collector.open_db(path)
    ts = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(time.time() - 3600))
    other = msg("942100", 'Pattern match "x" at ARGS:q.', tags=("attack-sqli",))
    for i, (uri, msgs) in enumerate(
        [
            ("/compose.php", [VPN, XSS1, XSS2]),  # 10 points: both matches on body_html
            ("/compose.php?draft=1", [XSS1, XSS2, other]),  # 15: still 5 without body_html
            ("/other.php", [XSS1, XSS2]),  # another path: not touched
        ]
    ):
        e = entry(msgs, uid=f"t{i}", host="waftest.example.org", uri=uri, time_=ts)
        assert collector.store(db, e, MODES, lambda ip: "")
    db.commit()
    return path


def test_proposal_validates_everything(db_path, sites):
    ex, e = tuning.proposal(1, "ARGS:body_html", sites, db_path=db_path)
    assert e is None and ex == {
        "rules": ["941100", "941160"],
        "target": "ARGS:body_html",
        "url": "/compose.php",
        "match": "exact",
        "site": "waftest.example.org",
    }
    assert tuning.proposal(1, "ARGS:body_html", sites, rules=["941160"], db_path=db_path)[0]["rules"] == ["941160"]
    assert "did not match" in tuning.proposal(1, "ARGS:body_html", sites, rules=["4107052"], db_path=db_path)[1]
    assert "No OWASP rule" in tuning.proposal(1, "ARGS:q", sites, db_path=db_path)[1]
    assert "cannot be used" in tuning.proposal(1, 'ARGS:x"', sites, db_path=db_path)[1]
    assert "cannot be used" in tuning.proposal(1, "ARGS:/.*/", sites, db_path=db_path)[1]
    assert tuning.proposal(99, "ARGS:q", sites, db_path=db_path)[1] == "Event not found"
    ex, e = tuning.proposal(2, "ARGS:body_html", sites, with_site=False, db_path=db_path)
    assert ex["url"] == "/compose.php" and ex["site"] == ""  # path without the query string
    assert "not one of the panel's site names" in tuning.proposal(1, "ARGS:body_html", {}, db_path=db_path)[1]


def test_generated_rule_is_scoped_and_lints(db_path, sites):
    ex, _ = tuning.proposal(1, "ARGS:body_html", sites, db_path=db_path)
    text = tuning.generated_rule(ex, sites)
    assert '"@streq /compose.php"' in text and "SERVER_NAME" in text
    assert "ctl:ruleRemoveTargetById=941100;ARGS:body_html,ctl:ruleRemoveTargetById=941160;ARGS:body_html" in text
    assert lint({"pre.conf": text}) == []


def test_impact(db_path, sites):
    ex, _ = tuning.proposal(1, "ARGS:body_html", sites, db_path=db_path)
    cfg = dict(collector.load_config(), inbound_threshold=5, _modes={})
    im = tuning.impact(ex, sites, cfg, db_path=db_path)
    assert im["events"] == 2 and im["below"] == 1  # the one with the extra ARGS:q match stays over the threshold


@pytest.fixture
def main(tmp_path, monkeypatch, sites, db_path):
    openwaf._loaded_stamp = max(
        os.path.getmtime(os.path.join(os.path.dirname(openwaf.__file__), f))
        for f in os.listdir(os.path.dirname(openwaf.__file__))
        if f.endswith(".py")
    )
    mod = importlib.import_module("modsec_waf_main")
    for k in ("CONFIG_FILE", "STATE_DIR", "LOCK_FILE", "LOG_DIR", "MODES_FILE"):
        monkeypatch.setattr(paths, k, str(tmp_path / k.lower()))
    applied = []
    monkeypatch.setattr(engine, "apply", lambda cfg, s=None, lock_timeout=None: applied.append(cfg) or {"status": True})
    monkeypatch.setattr(panel, "sites", lambda: sites)
    monkeypatch.setattr(panel, "write_log", lambda m: None)
    obj = mod.modsec_waf_main()
    obj.applied = applied
    return obj


def test_panel_field_exclusion(main):
    r = main.preview_field_exclusion({"log_id": "1", "target": "ARGS:body_html"})
    assert r["status"] and r["impact"]["events"] == 2 and not r["exists"] and "4103001" in r["rule_text"]
    assert main.preview_field_exclusion({"log_id": "1", "target": "ARGS:a b"})["status"] is False
    r = main.add_field_exclusion({"log_id": "1", "target": "ARGS:body_html", "rule_list": "941100"})
    assert r["status"], r
    ex = config.load()["exclusions"]
    assert len(ex) == 1 and ex[0]["rules"] == ["941100"] and ex[0]["note"] == "false positive from event #1"
    assert main.add_field_exclusion({"log_id": "1", "target": "ARGS:body_html", "rule_list": "941100"})["msg"].startswith(
        "This exclusion exists"
    )
    assert main.preview_field_exclusion({"log_id": "1", "target": "ARGS:body_html", "rule_list": "941100"})["exists"]


def test_status_warns_about_monitor_without_end(main, sites):
    cfg = config.load()
    cfg.update(enabled=True, mode="detect", monitor_until=0)
    cfg["sites"] = {
        "second.example.org": {"mode": "detect"},
        "waftest.example.org": {"mode": "detect", "monitor_until": 1},
        "gone.example.org": {"mode": "detect"},
    }
    config.save(cfg)
    assert main.get_status({})["monitor_open"] == ["global", "second.example.org"]
    cfg.update(enabled=False)
    config.save(cfg)
    assert main.get_status({})["monitor_open"] == []


def test_set_global_log_summarize(main):
    assert config.load()["log_summarize"] is False  # default: log everything, as before
    main.set_global({"log_summarize": "1"})
    assert config.load()["log_summarize"] is True


# ------------------------------------------------------------------ one daily update for geo + network lists
@pytest.fixture
def lists_env(tmp_path, monkeypatch, sites):
    for k in ("CONFIG_FILE", "STATE_DIR", "LOCK_FILE", "LOG_DIR"):
        monkeypatch.setattr(paths, k, str(tmp_path / k.lower()))
    os.makedirs(paths.STATE_DIR)
    os.makedirs(paths.LOG_DIR)
    monkeypatch.setattr(paths, "GEO_LOG", str(tmp_path / "geo.log"))
    monkeypatch.setattr(paths, "ANON_LOG", str(tmp_path / "anon.log"))
    monkeypatch.setattr(util, "redirect_output", lambda p: None)
    monkeypatch.setattr(lists, "redirect_output", lambda p: None)
    monkeypatch.setattr(panel, "sites", lambda: sites)
    applied = []
    monkeypatch.setattr(
        engine, "apply", lambda cfg, s=None, lock_timeout=None: applied.append(1) or {"status": True, "msg": "ok"}
    )
    state = {"geo": False, "anon": []}
    monkeypatch.setattr(geo, "update", lambda source, force=False: state["geo"])
    monkeypatch.setattr(geo, "write_error", lambda m: None)

    def fake_anon_update(names=None, changed=None, held_changed=None):
        changed.extend(state["anon"])
        return {}

    monkeypatch.setattr(anon, "update", fake_anon_update)
    return state, applied


@pytest.mark.parametrize(
    "settings,geo_changed,anon_changed,why",
    [
        ({}, True, ["tor", "relay"], []),  # nothing in use: no reload at all
        ({"country": {"mode": "block", "list": ["CN"]}}, True, [], ["country database"]),
        ({"country": {"mode": "block", "list": ["CN"]}}, False, ["datacenter"], []),
        ({"anon": {"categories": {"tor": "block", "vpn": "off", "datacenter": "off"}}}, False, ["datacenter"], []),
        ({"anon": {"categories": {"tor": "block", "vpn": "off", "datacenter": "off"}}}, False, ["relay"], ["network lists"]),
        ({"anon": {"categories": {"tor": "block"}, "allow_relay": False}}, False, ["relay"], []),
        (
            {"country": {"mode": "allow", "list": ["GB"]}, "anon": {"categories": {"vpn": "monitor"}}},
            True,
            ["vpn"],
            ["country database", "network lists"],
        ),
    ],
)
def test_daily_update_reapplies_once_and_only_when_needed(lists_env, settings, geo_changed, anon_changed, why):
    state, applied = lists_env
    config.save(config.merge(settings))
    state.update(geo=geo_changed, anon=anon_changed)
    assert lists.update() == why
    assert len(applied) == (1 if why else 0)


def test_cron_runs_one_job():
    with open(os.path.join(os.path.dirname(openwaf.__file__), "..", "install.sh")) as f:
        cron = [ln for ln in f.read().splitlines() if ln.startswith(("23 4", "41 4"))]
    assert cron == ["23 4 * * * root $pybin $install_path/lib/lists.py update >/dev/null 2>&1"]


def test_anon_update_reports_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "ANON_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path))
    body = "\n".join(f"20.{2 * i}.0.0/16" for i in range(100))
    monkeypatch.setattr(anon, "_fetch", lambda url: body)
    changed: list = []
    assert anon.update(["tor"], changed=changed) == {"tor": 100} and changed == ["tor"]
    changed = []
    anon.update(["tor"], changed=changed)
    assert changed == []  # same content: not rewritten, no re-apply
    assert json.loads((tmp_path / "anon.json").read_text())["tor"]["entries"] == 100


@pytest.mark.parametrize(
    "uri",
    ["/c%22%0aSecRuleEngine%20Off", "/c%0d%0aSecRuleEngine%20Off", "/a%5cb.php", "/a%00b", "/x/../compose.php", "//compose.php"],
)
def test_event_path_must_be_plain(tmp_path, sites, uri):
    """The path of the event comes from the request as well: a decoded quote / line break must never reach a rule."""
    path = str(tmp_path / "p.db")
    db = collector.open_db(path)
    assert collector.store(db, entry([XSS1, XSS2], uid="p1", host="waftest.example.org", uri=uri), MODES, lambda ip: "")
    db.commit()
    ex, e = tuning.proposal(1, "ARGS:body_html", sites, db_path=path)
    assert ex is None and e.startswith("The event's path cannot be used")


def test_control_characters_never_reach_a_rule(sites):
    from openwaf import generator, validate

    for url in ("/c%0aSecRuleEngine%20Off", "/c%0d", "/a%7f", "/a%00"):
        assert "control characters" in validate.check_url(url, "exact")
        with pytest.raises(ValueError):
            generator.url_op("exact", url)
    with pytest.raises(ValueError):
        generator.url_op("regex", "^/a\nb")
    assert validate.check_url("/a%20b", "prefix") is None  # an encoded space is fine


def test_daily_update_retries_a_skipped_or_failed_apply(lists_env, monkeypatch):
    state, applied = lists_env
    config.save(config.merge({"country": {"mode": "block", "list": ["CN"]}}))
    state.update(geo=True, anon=[])
    monkeypatch.setattr(engine, "apply", lambda cfg, s=None, lock_timeout=None: {"status": False, "msg": "httpd -t failed"})
    assert lists.update() == ["country database"]
    with open(lists.pending_file()) as f:
        assert json.load(f)["why"] == ["country database"]
    # next day: nothing changed, but the owed re-apply runs
    state.update(geo=False, anon=[])
    monkeypatch.setattr(
        engine, "apply", lambda cfg, s=None, lock_timeout=None: applied.append(1) or {"status": True, "msg": "ok"}
    )
    assert lists.update() == ["country database"] and applied == [1]
    assert not os.path.exists(lists.pending_file())
    assert lists.update() == [] and applied == [1]


def test_anon_paths_refuse_control_characters(main):
    r = main.set_anon({"cat_tor": "off", "anon_paths": "/login\n/a%0ab"})
    assert r["status"] is False and "control characters" in r["msg"]
    from openwaf import generator

    cfg = config.defaults()
    cfg["anon"].update(categories={"tor": "block", "vpn": "off", "datacenter": "off"}, paths=["/a%0ab"])
    with pytest.raises(ValueError):
        generator.anon_rules(cfg, {}, {"anon_files": {"tor": "/x/tor.txt"}})


def test_panel_preview_refuses_a_second_one(main):
    from openwaf import preview

    with preview.single_flight():
        assert main.preview_block({"kind": "crs"})["msg"].startswith("A preview is already running")
