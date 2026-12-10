# SPDX-License-Identifier: Apache-2.0
"""openwaf/panel.py outside a panel (public == None): the plain-Python fallbacks used by tests, CI and cron."""

import shutil
import subprocess
import time

from openwaf import panel, paths


def test_fallbacks_without_the_panel(tmp_path):
    assert panel.public is None
    assert panel.shell("echo hi; echo err >&2").split() == ["hi", "err"]
    assert panel.sites() == {} and panel.webserver() == "apache"
    rid = panel.random_id(12)
    assert len(rid) == 12 and rid.isalnum() and panel.random_id() != panel.random_id()
    f = tmp_path / "x.log"
    f.write_text("".join(f"line {i}\n" for i in range(10)))
    assert panel.tail(str(f), 2) == "line 8\nline 9\n"
    panel.write_log("ignored without the panel")


def test_start_script_and_script_running(tmp_path, monkeypatch):
    lib = tmp_path / "modsec_waf/lib"
    lib.mkdir(parents=True)
    (lib / "sleepy.sh").write_text("echo started; sleep 3\n")
    monkeypatch.setattr(paths, "PLUGIN_DIR", str(tmp_path / "modsec_waf"))
    log = tmp_path / "out.log"
    log.symlink_to(tmp_path / "victim")  # never followed
    try:
        panel.start_script("sleepy.sh", log=str(log))
        raise AssertionError("symlinked log accepted")
    except OSError:
        pass
    assert not (tmp_path / "victim").exists()
    log.unlink()
    panel.start_script("sleepy.sh", log=str(log))
    for _ in range(50):
        if log.exists() and log.read_text():
            break
        time.sleep(0.05)
    assert log.read_text() == "started\n"
    # without pgrep (minimal containers) the error text must not count as "running"
    assert panel.script_running("sleepy.sh") is bool(shutil.which("pgrep"))
    assert panel.script_running("not-there.sh") is False
    if shutil.which("pkill"):
        subprocess.run(["pkill", "-f", str(lib / "sleepy.sh")], check=False)
