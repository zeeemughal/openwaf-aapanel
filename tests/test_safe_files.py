# SPDX-License-Identifier: Apache-2.0
"""Files root writes in the log directory: symlinks / hard links are refused, the directory is taken back."""

import errno
import json
import logging
import os

import pytest

from openwaf import collector, paths, util


def test_open_log_refuses_symlink(tmp_path):
    target = tmp_path / "shadow"
    target.write_text("secret\n")
    link = tmp_path / "geo.log"
    link.symlink_to(target)
    with pytest.raises(OSError) as e:
        util.open_log(str(link), truncate=True)
    assert e.value.errno == errno.ELOOP
    assert target.read_text() == "secret\n"


def test_open_log_refuses_hard_link(tmp_path):
    target = tmp_path / "shadow"
    target.write_text("secret\n")
    os.link(target, tmp_path / "geo.log")
    with pytest.raises(OSError):
        util.open_log(str(tmp_path / "geo.log"), truncate=True)
    assert target.read_text() == "secret\n"  # not truncated: the checks run before any write


def test_open_log_creates_and_truncates(tmp_path):
    p = tmp_path / "geo.log"
    p.write_text("old run\n")
    fd = util.open_log(str(p), truncate=True)
    os.write(fd, b"new\n")
    os.close(fd)
    assert p.read_text() == "new\n"


def test_redirect_output_refuses_symlink(tmp_path):
    (tmp_path / "x.log").symlink_to(tmp_path / "elsewhere")
    with pytest.raises(OSError):
        util.redirect_output(str(tmp_path / "x.log"))
    assert not (tmp_path / "elsewhere").exists()


def test_pop_log_arg():
    argv = ["geo.py", "update", "--log", "/x/geo.log", "--force"]
    assert util.pop_log_arg(argv) == "/x/geo.log" and argv == ["geo.py", "update", "--force"]
    assert util.pop_log_arg(["geo.py"]) is None


def test_secure_root_dir_removes_planted_links(tmp_path):
    d = tmp_path / "logs"
    (d / "sub").mkdir(parents=True)
    (d / "audit.log").write_text("")
    (d / "geo.log").symlink_to("/etc/passwd")
    (d / "sub" / "x").symlink_to("/etc/shadow")
    os.chmod(d, 0o777)
    util.secure_root_dir(str(d))
    assert sorted(os.listdir(d)) == ["audit.log", "sub"] and os.listdir(d / "sub") == []
    assert oct(d.stat().st_mode & 0o777) == "0o750"


def test_secure_root_dir_refuses_symlinked_dir(tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "logs").symlink_to(tmp_path / "real")
    with pytest.raises(OSError):
        util.secure_root_dir(str(tmp_path / "logs"))


@pytest.fixture
def collector_env(monkeypatch, tmp_path):
    data = tmp_path / "data"
    for d in ("logs", "state", "db"):
        (data / d).mkdir(parents=True)
    monkeypatch.setattr(paths, "AUDIT_LOG", str(data / "logs/audit.log"))
    monkeypatch.setattr(paths, "DB_FILE", str(data / "db/waf.db"))
    monkeypatch.setattr(paths, "CONFIG_FILE", str(data / "config.json"))
    monkeypatch.setattr(paths, "MODES_FILE", str(data / "state/site_modes.json"))
    monkeypatch.setattr(collector, "STATE_FILE", str(data / "state/collector.json"))
    monkeypatch.setattr(collector, "LOCK_FILE", str(data / "state/collector.lock"))
    return data


def test_collector_does_not_follow_or_truncate_symlinked_audit_log(collector_env, tmp_path, monkeypatch, events):
    target = tmp_path / "victim"
    target.write_text("\n".join(json.dumps(e["entry"]) for e in events) + "\n")
    size = target.stat().st_size
    (collector_env / "logs/audit.log").symlink_to(target)
    monkeypatch.setattr(collector, "ROTATE_BYTES", 10)
    assert collector.run(quiet=True) == 0
    assert target.stat().st_size == size


def test_collector_refuses_to_truncate_hard_link(collector_env, tmp_path, monkeypatch, events):
    log = collector_env / "logs/audit.log"
    log.write_text("\n".join(json.dumps(e["entry"]) for e in events) + "\n")
    os.link(log, tmp_path / "other-name")  # e.g. a hard link to a file root cares about
    monkeypatch.setattr(collector, "ROTATE_BYTES", 10)
    assert collector.run(quiet=True) == 0  # refused before reading
    assert log.stat().st_size > 0


def test_collector_truncate_checks_inode(collector_env, tmp_path):
    log = collector_env / "logs/audit.log"
    log.write_text("x\n")
    st = os.stat(log)
    os.rename(log, tmp_path / "rotated")  # kept alive, so the new file cannot reuse the inode number
    log.write_text("replaced\n")
    with pytest.raises(OSError):
        collector._truncate_audit_log(str(log), st)
    assert log.read_text() == "replaced\n"


def test_setup_logging_once_and_no_symlinks(tmp_path):
    root = logging.getLogger("openwaf")
    before = list(root.handlers)
    try:
        util.setup_logging(str(tmp_path))
        util.setup_logging(str(tmp_path))  # e.g. after the panel re-imported the package
        mine = [h for h in root.handlers if getattr(h, "openwaf_path", None) == str(tmp_path / "openwaf.log")]
        assert len(mine) == 1
        logging.getLogger("openwaf.test").warning("hello")
        mine[0].flush()
        assert "WARNING openwaf.test" in (tmp_path / "openwaf.log").read_text()
        other = tmp_path / "other"
        other.mkdir()
        (other / "openwaf.log").symlink_to(tmp_path / "victim")
        util.setup_logging(str(other))  # refuses quietly, no file created through the link
        assert not (tmp_path / "victim").exists()
    finally:
        for h in list(root.handlers):
            if h not in before:
                root.removeHandler(h)
                h.close()
