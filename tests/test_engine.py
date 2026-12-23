# SPDX-License-Identifier: Apache-2.0
"""engine.apply(): swap, `httpd -t`, rollback of conf dir + include file + site modes, and locking."""

import os
import subprocess
import sys
import textwrap
import threading
import time

import pytest

from openwaf import config, engine, panel, paths, watchdog

SITES = {"a.org": {"domains": ["a.org", "www.a.org"]}}


@pytest.fixture
def apache(tmp_path, monkeypatch):
    """Fake aaPanel layout with an `httpd` that answers -t with "Syntax OK" unless the file `fail` exists."""
    data, ap = tmp_path / "data", tmp_path / "apache"
    (ap / "bin").mkdir(parents=True)
    (ap / "modules").mkdir()
    (ap / "modules/mod_security2.so").write_text("")
    (data / "crs/current/rules").mkdir(parents=True)
    for d in ("state", "logs", "conf"):
        (data / d).mkdir()
    httpd = ap / "bin/httpd"
    httpd.write_text(
        textwrap.dedent(
            f"""\
            #!/bin/sh
            [ -n "$SLOW" ] && echo start >> {tmp_path}/trace && sleep "$SLOW" && echo end >> {tmp_path}/trace
            if [ -e {tmp_path}/fail ]; then echo "AH00526: Syntax error on line 3"; exit 1; fi
            echo "Syntax OK"
            """
        )
    )
    httpd.chmod(0o755)
    values = {
        "DATA_DIR": str(data),
        "CONF_DIR": str(data / "conf"),
        "STATE_DIR": str(data / "state"),
        "LOG_DIR": str(data / "logs"),
        "CRS_DIR": str(data / "crs/current"),
        "GEO_DIR": str(data / "geo"),
        "MODES_FILE": str(data / "state/site_modes.json"),
        "LOCK_FILE": str(data / "state/openwaf.lock"),
        "HTTPD": str(httpd),
        "MODULE_SO": str(ap / "modules/mod_security2.so"),
        "INCLUDE_FILE": str(tmp_path / "0.modsec_waf.conf"),
    }
    for k, v in values.items():
        monkeypatch.setattr(paths, k, v)
    reloads = []
    monkeypatch.setattr(panel, "reload_apache", lambda: reloads.append(1))
    monkeypatch.setattr(engine.time, "sleep", lambda s: None)
    # previous, working state
    (data / "conf/main.conf").write_text("# previous\n")
    (data / "state/site_modes.json").write_text('{"previous": true}')
    (tmp_path / "0.modsec_waf.conf").write_text("# previous include\n")
    return {"tmp": tmp_path, "data": data, "reloads": reloads}


def cfg(**kw):
    return dict(config.defaults(), enabled=True, **kw)


def previous_state_intact(a):
    assert (a["data"] / "conf/main.conf").read_text() == "# previous\n"
    assert sorted(os.listdir(a["data"] / "conf")) == ["main.conf"]
    assert (a["tmp"] / "0.modsec_waf.conf").read_text() == "# previous include\n"
    assert (a["data"] / "state/site_modes.json").read_text() == '{"previous": true}'
    assert not os.path.exists(str(a["data"] / "conf.new"))


def test_apply_swaps_in_new_config_and_reloads(apache):
    r = engine.apply(cfg(), SITES)
    assert r == {"status": True, "msg": "ok", "reloaded": True}
    assert "SecRuleEngine On" in (apache["data"] / "conf/main.conf").read_text()
    assert "Include " in (apache["tmp"] / "0.modsec_waf.conf").read_text()
    assert '"global": "detect"' in (apache["data"] / "state/site_modes.json").read_text()
    assert apache["reloads"] == [1]


def test_failed_configtest_restores_conf_include_and_modes(apache):
    (apache["tmp"] / "fail").write_text("")
    r = engine.apply(cfg(), SITES)
    assert r["status"] is False and "Syntax error" in r["msg"] and "rolled back" in r["msg"]
    previous_state_intact(apache)
    assert apache["reloads"] == []


def test_failed_configtest_removes_include_that_did_not_exist(apache):
    os.remove(apache["tmp"] / "0.modsec_waf.conf")
    (apache["tmp"] / "fail").write_text("")
    assert engine.apply(cfg(), SITES)["status"] is False
    assert not (apache["tmp"] / "0.modsec_waf.conf").exists()


def test_exception_during_swap_restores_everything(apache, monkeypatch):
    def boom(path, data):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(engine, "write_json", boom)  # fails after the conf dir and include were swapped
    r = engine.apply(cfg(), SITES)
    assert r["status"] is False and "No space left" in r["msg"] and "restored" in r["msg"]
    previous_state_intact(apache)


def test_generation_error_touches_nothing(apache, monkeypatch):
    def boom(*a):
        raise ValueError("bad settings")

    monkeypatch.setattr(engine.generator, "generate", boom)
    r = engine.apply(cfg(), SITES)
    assert r["status"] is False and "bad settings" in r["msg"]
    previous_state_intact(apache)


def test_concurrent_applies_do_not_overlap(apache, monkeypatch):
    monkeypatch.setenv("SLOW", "0.3")
    results = []
    threads = [threading.Thread(target=lambda: results.append(engine.apply(cfg(), SITES))) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert [r["status"] for r in results] == [True] * 3
    trace = (apache["tmp"] / "trace").read_text().split()
    assert trace == ["start", "end"] * 3  # never start, start


def test_apply_waits_for_another_process_then_gives_up(apache):
    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            f"import fcntl,time; f=open({paths.LOCK_FILE!r},'w'); fcntl.flock(f, fcntl.LOCK_EX); "
            "print('locked', flush=True); time.sleep(5)",
        ],
        stdout=subprocess.PIPE,
    )
    try:
        assert holder.stdout.readline().strip() == b"locked"
        t = time.monotonic()
        r = engine.apply(cfg(), SITES, lock_timeout=0.3)
        assert r["status"] is False and "try again" in r["msg"] and time.monotonic() - t < 3
        previous_state_intact(apache)
        assert watchdog.run(now=1000) is None  # the watchdog skips its minute instead of waiting
    finally:
        holder.kill()
        holder.wait()
    assert engine.apply(cfg(), SITES)["status"] is True  # free again


def test_lock_is_reentrant(apache):
    with config.lock(), config.lock():
        assert engine.apply(cfg(), SITES)["status"] is True


def test_unsecurable_log_directory_refuses_apply(apache, monkeypatch):
    def boom(path, mode=0o750):
        raise OSError(40, "Too many levels of symbolic links")

    monkeypatch.setattr(engine, "secure_root_dir", boom)
    r = engine.apply(cfg(), SITES)
    assert r["status"] is False and "log directory" in r["msg"]
    previous_state_intact(apache)


# ---------------------------------------------------------------- new module / rule set (lib/build_modsec.sh)


def test_apply_if_attached_loads_the_new_rule_set(apache, monkeypatch):
    monkeypatch.setattr(paths, "CONFIG_FILE", str(apache["data"] / "config.json"))
    config.save(cfg())
    # the rule set just switched in: its crs-setup example names its setup version
    (apache["data"] / "crs/current/crs-setup.conf.example").write_text('    setvar:tx.crs_setup_version=4320"\n')
    r = engine.apply_if_attached()
    assert r == {"status": True, "msg": "ok", "reloaded": True}
    assert "setvar:tx.crs_setup_version=4320" in (apache["data"] / "conf/crs-setup.conf").read_text()
    assert apache["reloads"] == [1]


def test_apply_if_attached_rolls_back_when_apache_rejects_it(apache, monkeypatch):
    monkeypatch.setattr(paths, "CONFIG_FILE", str(apache["data"] / "config.json"))
    config.save(cfg())
    (apache["tmp"] / "fail").write_text("")
    r = engine.apply_if_attached()
    assert r["status"] is False and "rolled back" in r["msg"] and r["rejected"] is True
    previous_state_intact(apache)
    assert apache["reloads"] == []


def test_apply_if_attached_busy_lock_is_not_a_rejection(apache, monkeypatch):
    # build_modsec.sh detaches the WAF only when Apache rejects the configuration, never when the lock was busy
    from openwaf.util import LockTimeout

    def busy(timeout=None):
        raise LockTimeout("busy")

    monkeypatch.setattr(config, "lock", busy)
    r = engine.apply_if_attached(lock_timeout=1)
    assert r["status"] is False and r["busy"] is True and "rejected" not in r
    previous_state_intact(apache)
    assert apache["reloads"] == []


def test_apply_if_attached_leaves_a_detached_waf_alone(apache, monkeypatch):
    monkeypatch.setattr(paths, "CONFIG_FILE", str(apache["data"] / "config.json"))
    config.save(cfg())
    os.remove(apache["tmp"] / "0.modsec_waf.conf")
    r = engine.apply_if_attached()
    assert r["status"] is True and r["reloaded"] is False
    assert (apache["data"] / "conf/main.conf").read_text() == "# previous\n"
    assert not (apache["tmp"] / "0.modsec_waf.conf").exists()
    assert apache["reloads"] == []
