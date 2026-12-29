# SPDX-License-Identifier: Apache-2.0
"""Install update (openwaf.selfupdate) and "Check now" (updatecheck.check_now): URLs built here, only newer versions,
redirects only to GitHub, size caps, SHA-256 before extracting, zip path checks, backup before the copy, refused while
busy, and no request while the update notice is off."""

import hashlib
import importlib
import io
import json
import os
import sqlite3
import stat
import time
import zipfile

import pytest

import openwaf
from openwaf import engine, panel, paths, selfupdate as su, updatecheck as uc
from openwaf.util import FileLock

PKG = os.path.dirname(openwaf.__file__)
NEW = "9.9.9"


def make_zip(version=NEW, files=None, link=None):
    entries = {
        "modsec_waf/info.json": json.dumps({"versions": version}),
        "modsec_waf/openwaf/__init__.py": f'"""pkg"""\n\nVERSION = "{version}"\n',
        "modsec_waf/modsec_waf_main.py": "# new main\n",
        "modsec_waf/install.sh": '#!/bin/bash\necho "install.sh ran"\n',
    }
    entries.update(files or {})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("modsec_waf/", "")
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            z.writestr(info, data)
        if link:
            info = zipfile.ZipInfo(link)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            z.writestr(info, "/etc/passwd")
    return buf.getvalue()


def release(data, version=NEW, sha=None):
    """A fetcher serving the release's zip and .sha256 (records the URLs asked for)."""
    zip_url, sha_url = su.asset_urls(version)
    sha = sha or hashlib.sha256(data).hexdigest()
    files = {zip_url: data, sha_url: f"{sha}  modsec_waf-{version}.zip\n".encode()}
    calls = []

    def fetch(url, headers):
        calls.append((url, dict(headers)))
        return uc.Response(200, files[url]) if url in files else uc.Response(404)

    fetch.calls = calls
    return fetch


@pytest.fixture
def box(tmp_path, monkeypatch):
    """A plugin folder with the installed (old) version and a data folder, all under tmp_path."""
    data = tmp_path / "data"
    plugin = tmp_path / "plugin"
    (plugin / "openwaf").mkdir(parents=True)
    (plugin / "openwaf" / "__init__.py").write_text('VERSION = "1.0.0"\n')
    (plugin / "modsec_waf_main.py").write_text("# old main\n")
    (plugin / "only_old.txt").write_text("kept")
    for d in ("conf", "state", "logs", "db"):
        (data / d).mkdir(parents=True)
    (data / "config.json").write_text('{"enabled": true}')
    (data / "conf" / "main.conf").write_text("# rules")
    with sqlite3.connect(str(data / "db" / "waf.db")) as db:
        db.execute("create table events (id integer)")
        db.execute("insert into events values (1)")
    include = tmp_path / "0.modsec_waf.conf"
    include.write_text("Include x")
    for k, v in {
        "DATA_DIR": data,
        "PLUGIN_DIR": plugin,
        "STATE_DIR": data / "state",
        "CONF_DIR": data / "conf",
        "LOG_DIR": data / "logs",
        "CONFIG_FILE": data / "config.json",
        "DB_FILE": data / "db" / "waf.db",
        "INCLUDE_FILE": include,
        "LOCK_FILE": data / "state" / "openwaf.lock",
    }.items():
        monkeypatch.setattr(paths, k, str(v))
    monkeypatch.setattr(su, "CRON_FILE", str(tmp_path / "cron"))
    monkeypatch.setattr(panel, "script_running", lambda name: False)
    monkeypatch.setattr(panel, "write_log", lambda msg: None)
    return tmp_path


def untouched(box):
    plugin = box / "plugin"
    return (plugin / "modsec_waf_main.py").read_text() == "# old main\n" and not (box / "data" / "backups").exists()


# ---------------------------------------------------------------- URLs and versions


def test_urls_are_built_here_from_a_strict_version():
    assert su.asset_urls("1.9.0") == (
        "https://github.com/zeeemughal/openwaf-aapanel/releases/download/v1.9.0/modsec_waf-1.9.0.zip",
        "https://github.com/zeeemughal/openwaf-aapanel/releases/download/v1.9.0/modsec_waf-1.9.0.zip.sha256",
    )
    for bad in ("1.9", "v1.9.0", "1.9.0/../x", "01.9.0", "1.9.0-rc1", "", None):
        with pytest.raises(ValueError):
            su.asset_urls(bad)


def test_only_a_strictly_newer_version():
    assert su.is_newer("1.10.0", "1.9.9") and su.is_newer("2.0.0", "1.99.99")
    assert not su.is_newer("1.9.0", "1.9.0") and not su.is_newer("1.8.9", "1.9.0") and not su.is_newer("x", "1.0.0")


def test_an_older_or_equal_version_is_refused_without_a_request(box):
    f = release(make_zip("1.0.0"), "1.0.0")
    r = su.install("1.0.0", f, current="1.0.0")
    assert r["status"] == "failed" and "not newer" in r["msg"] and f.calls == [] and untouched(box)


# ---------------------------------------------------------------- download


@pytest.mark.parametrize(
    "url,ok",
    [
        ("https://github.com/x", True),
        ("https://release-assets.githubusercontent.com/github-production-release-asset/1/2", True),
        ("https://objects.githubusercontent.com/x", True),
        ("http://release-assets.githubusercontent.com/x", False),  # not https
        ("https://evil.example/x", False),
        ("https://github.com.evil.example/x", False),
        ("https://user@github.com/x", False),
        ("https://github.com:8443/x", False),
        ("https://github.com:99999/x", False),
        ("ftp://github.com/x", False),
    ],
)
def test_redirects_only_to_github_hosts(url, ok):
    assert uc.redirect_allowed(url, su.ASSET_HOSTS) is ok


def test_the_redirect_handler_refuses_other_hosts():
    import urllib.request

    class FP:
        closed = False

        def close(self):
            self.closed = True

    h = uc._HostRedirect(su.ASSET_HOSTS)
    req = urllib.request.Request("https://github.com/a")
    fp = FP()
    with pytest.raises(uc.CheckError, match="unexpected address"):
        h.redirect_request(req, fp, 302, "Found", {}, "https://evil.example/x")
    assert fp.closed
    assert h.redirect_request(req, FP(), 302, "Found", {}, "https://release-assets.githubusercontent.com/x") is not None
    assert h.max_redirections == uc.MAX_REDIRECTS


def test_the_update_check_itself_still_follows_no_redirect(_no_real_update_check, monkeypatch):
    real_get = _no_real_update_check
    seen = []

    class Opener:
        def open(self, request, timeout):
            raise OSError("stop")

    def build(*handlers):
        seen.extend(type(h).__name__ for h in handlers)
        return Opener()

    monkeypatch.setattr(uc.urllib.request, "build_opener", build)
    with pytest.raises(OSError):
        real_get(uc.API_URL, uc.request_headers(), uc.MAX_BYTES)
    assert "_NoRedirect" in seen and "_HostRedirect" not in seen
    seen.clear()
    with pytest.raises(OSError):
        real_get("https://github.com/x", {}, 10, su.ASSET_HOSTS)
    assert "_HostRedirect" in seen


def test_downloads_use_the_caps_the_timeout_and_the_github_hosts(box, monkeypatch):
    asked = []

    def fake(url, headers, timeout=0, cap=0, hosts=()):
        asked.append((url, timeout, cap, hosts, headers))
        return uc.Response(404)

    monkeypatch.setattr(uc, "https_get", fake)
    r = su.install(NEW)
    assert r["status"] == "failed" and "HTTP 404" in r["msg"] and untouched(box)
    url, timeout, cap, hosts, headers = asked[0]
    assert url.endswith(".zip.sha256") and cap == su.SHA_MAX and hosts == su.ASSET_HOSTS and timeout == su.TIMEOUT
    assert headers == {"User-Agent": "openwaf-update-check"}


def test_an_oversized_download_is_refused(box):
    data = make_zip()
    f = release(data)
    big = uc.Response(200, b"x" * (su.ZIP_MAX + 1))
    zip_url = su.asset_urls(NEW)[0]
    r = su.install(NEW, lambda u, h: big if u == zip_url else f(u, h), current="1.0.0")
    assert r["status"] == "failed" and "too large" in r["msg"] and untouched(box)


@pytest.mark.parametrize(
    "text",
    [b"", b"nothex  modsec_waf-9.9.9.zip\n", b"ab" * 32 + b"  other.zip\n", b"AB" * 32 + b"\n", b"ab" * 32 + b"\nmore\n"],
)
def test_a_bad_sha256_file_is_refused(text):
    with pytest.raises(su.UpdateError):
        su.parse_sha(text, "modsec_waf-9.9.9.zip")


def test_sha256_lines_from_sha256sum_and_shasum():
    h = "ab" * 32
    for t in (f"{h}  modsec_waf-9.9.9.zip\n", f"{h} *modsec_waf-9.9.9.zip\n", f"{h}\n", h):
        assert su.parse_sha(t.encode(), "modsec_waf-9.9.9.zip") == h


def test_a_sha256_mismatch_changes_nothing(box):
    r = su.install(NEW, release(make_zip(), sha="0" * 64), current="1.0.0")
    assert r["status"] == "failed" and "SHA-256 mismatch" in r["msg"] and "nothing was changed" in r["msg"]
    assert untouched(box)


# ---------------------------------------------------------------- zip checks


@pytest.mark.parametrize(
    "name",
    ["/etc/cron.d/x", "modsec_waf/../x", "modsec_waf/a/../../x", "other/x", "modsec_waf\\x", "modsec_waf/./x",
     "modsec_waf//x", "C:/x", "x"],
)  # fmt: skip
def test_zip_paths_outside_the_plugin_are_refused(box, name):
    data = make_zip(files={name: "x"})
    r = su.install(NEW, release(data), current="1.0.0")
    assert r["status"] == "failed" and "unexpected path" in r["msg"] and untouched(box)


def test_links_in_the_zip_are_refused(box):
    r = su.install(NEW, release(make_zip(link="modsec_waf/lib/evil")), current="1.0.0")
    assert r["status"] == "failed" and "not a regular file" in r["msg"] and untouched(box)


def test_a_zip_of_another_version_or_not_a_plugin_is_refused(box):
    r = su.install(NEW, release(make_zip("9.9.8")), current="1.0.0")
    assert r["status"] == "failed" and "does not hold version 9.9.9" in r["msg"] and untouched(box)
    r = su.install(NEW, release(b"not a zip"), current="1.0.0")
    assert r["status"] == "failed" and "not a zip" in r["msg"] and untouched(box)


# ---------------------------------------------------------------- the update


def test_a_successful_update_backs_up_then_copies_and_runs_install_sh(box):
    old = box / "data" / "backups"
    old.mkdir(mode=0o700)
    for n in ("20200101-000000-0.1.0", "20200102-000000-0.2.0", "20200103-000000-0.3.0"):
        (old / n).mkdir()
    r = su.install(NEW, release(make_zip()), current="1.0.0")
    assert r["status"] == "done", r["msg"]
    plugin = box / "plugin"
    assert (plugin / "modsec_waf_main.py").read_text() == "# new main\n"
    assert (plugin / "only_old.txt").read_text() == "kept"  # copied over, like the manual upgrade
    assert su.installed_version() == NEW
    assert stat.S_IMODE(os.stat(plugin / "modsec_waf_main.py").st_mode) == 0o600
    assert stat.S_IMODE(os.stat(plugin / "openwaf").st_mode) == 0o700
    b = r["backup"]
    assert b.startswith(str(old)) and b in r["msg"] and "Reload" in r["msg"]
    assert stat.S_IMODE(os.stat(b).st_mode) == 0o700
    with open(os.path.join(b, "plugin", "modsec_waf_main.py")) as f:
        assert f.read() == "# old main\n"
    with open(os.path.join(b, "config.json")) as f:
        assert json.load(f) == {"enabled": True}
    assert os.path.isfile(os.path.join(b, "conf", "main.conf")) and os.path.isfile(os.path.join(b, "apache-include.conf"))
    with sqlite3.connect(os.path.join(b, "db", "waf.db")) as db:
        assert db.execute("select count(*) from events").fetchone()[0] == 1
    with open(os.path.join(b, "RESTORE.txt")) as f:
        assert "install.sh install" in f.read()
    assert sorted(os.listdir(old)) == ["20200103-000000-0.3.0", os.path.basename(b)]  # the last two kept
    assert not os.listdir(su.staging_root())  # staging cleaned
    res = su.last_result()
    assert res["status"] == "done" and res["version"] == NEW and res["from"] == "1.0.0" and res["backup"] == b


def test_install_sh_failing_after_the_copy_says_so_with_the_backup(box):
    data = make_zip(files={"modsec_waf/install.sh": "#!/bin/bash\nexit 3\n"})
    r = su.install(NEW, release(data), current="1.0.0")
    assert r["status"] == "failed" and "FAILED after the copy started" in r["msg"] and "exit code 3" in r["msg"]
    assert r["backup"] and r["backup"] in r["msg"] and os.path.isdir(r["backup"]) and "install.sh install` again" in r["msg"]


def test_backups_are_pruned_only_after_a_successful_update(box):
    data = make_zip(files={"modsec_waf/install.sh": "#!/bin/bash\nexit 3\n"})
    first = su.install(NEW, release(data), current="1.0.0")["backup"]  # the clean backup of the working version
    for _ in range(3):  # failed retries (one second apart: backups are named by the second)
        time.sleep(1.05)
        assert su.install(NEW, release(data), current="1.0.0")["status"] == "failed"
    assert os.path.isdir(first) and len(os.listdir(su.backup_root())) == 4
    time.sleep(1.05)
    assert su.install(NEW, release(make_zip()), current="1.0.0")["status"] == "done"
    assert len(os.listdir(su.backup_root())) == su.KEEP


def test_a_copy_failing_partway_says_the_plugin_may_be_partly_updated(box, monkeypatch):
    real, n = su.shutil.copyfileobj, []

    def flaky(src, dst, *a):
        if "/update/" in str(getattr(src, "name", "")):  # copy_plugin reads the staged files (not the backup)
            n.append(1)
        if len(n) == 2:
            raise OSError(28, "No space left on device")
        return real(src, dst, *a)

    monkeypatch.setattr(su.shutil, "copyfileobj", flaky)
    r = su.install(NEW, release(make_zip()), current="1.0.0")
    assert r["status"] == "failed" and "partly copied" in r["msg"] and "RESTORE.txt" in r["msg"]
    assert "click Install again" in r["msg"] and "install.sh install` again" not in r["msg"]  # files are a mix
    assert os.path.isdir(r["backup"])
    left = [f for _t, _d, fs in os.walk(box / "plugin") for f in fs if f.startswith(".openwaf-new-")]
    assert left == []


def test_the_next_run_removes_temp_files_of_an_interrupted_copy(box):
    (box / "plugin" / "openwaf" / ".openwaf-new-abc").write_text("half")
    su.install(NEW, release(b"x", sha="0" * 64), current="1.0.0")
    assert not (box / "plugin" / "openwaf" / ".openwaf-new-abc").exists()


@pytest.mark.parametrize("limit", ["ENTRIES_MAX", "UNZIPPED_MAX"])
def test_zips_with_too_many_entries_or_too_large_are_refused(box, monkeypatch, limit):
    monkeypatch.setattr(su, limit, 3 if limit == "ENTRIES_MAX" else 40)
    r = su.install(NEW, release(make_zip()), current="1.0.0")
    assert r["status"] == "failed" and ("too many entries" in r["msg"] or "too large when extracted" in r["msg"])
    assert untouched(box)


def test_the_real_install_sh_exits_non_zero_when_a_step_fails(tmp_path):
    import re
    import subprocess

    src = os.path.join(os.path.dirname(PKG), "install.sh")
    with open(src) as f:
        text = f.read()
    for var in ("install_path", "data_path", "include_file", "apache", "cron_file"):  # everything under tmp_path
        text, n = re.subn(rf"^{var}=.*$", f"{var}={tmp_path}/{var}", text, flags=re.M)
        assert n == 1
    script = tmp_path / "install.sh"
    script.write_text(text)
    (tmp_path / "data_path").write_text("a file where the data folder goes")  # mkdir fails, also as root
    r = subprocess.run(["bash", str(script), "install"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    out = r.stdout.decode()
    assert r.returncode != 0 and "installation is complete" not in out and "installation failed" in out
    assert not (tmp_path / "cron_file").exists()  # nothing after the failed step ran


def test_refused_while_an_engine_build_runs(box, monkeypatch):
    monkeypatch.setattr(panel, "script_running", lambda name: name == "build_modsec.sh")
    r = su.install(NEW, release(make_zip()), current="1.0.0")
    assert r["status"] == "failed" and "engine build" in r["msg"] and untouched(box)


def test_a_second_update_while_one_runs_ends_at_once(box):
    import threading

    f = release(make_zip())
    out = []
    with FileLock.get(su.lock_file()).hold(0):  # held by "the running update" (another thread here)
        t = threading.Thread(target=lambda: out.append(su.install(NEW, f, current="1.0.0")))
        t.start()
        t.join()
    assert out == [{"status": "busy"}] and f.calls == [] and untouched(box)


def test_not_enough_disk_space_changes_nothing(box, monkeypatch):
    class Full:
        f_bavail = 0
        f_frsize = 4096

    monkeypatch.setattr(su.os, "statvfs", lambda p: Full())
    r = su.install(NEW, release(make_zip()), current="1.0.0")
    assert r["status"] == "failed" and "disk space" in r["msg"] and "nothing was changed" in r["msg"]
    assert (box / "plugin" / "modsec_waf_main.py").read_text() == "# old main\n"


def test_an_interrupted_update_is_not_shown_as_running(box):
    su._save(status="running", version=NEW, msg="Downloading", backup="", copied=False, **{"from": "1.0.0"})
    res = su.last_result()
    assert res["status"] == "failed" and "stopped before it finished" in res["msg"] and "partly" not in res["msg"]
    su._save(status="running", version=NEW, msg="Copying", backup="/b", copied=True, **{"from": "1.0.0"})
    res = su.last_result()
    assert "stopped before it finished" in res["msg"] and "partly copied" in res["msg"] and "/b" in res["msg"]
    assert "install.sh install` again" not in res["msg"]
    su._save(status="running", version=NEW, msg="install.sh", backup="/b", copied=True, stage="install", **{"from": "1.0.0"})
    assert "install.sh install` again" in su.last_result()["msg"]


# ---------------------------------------------------------------- panel methods


@pytest.fixture
def main(box, monkeypatch):
    openwaf._loaded_stamp = max(os.path.getmtime(os.path.join(PKG, f)) for f in os.listdir(PKG) if f.endswith(".py"))
    mod = importlib.import_module("modsec_waf_main")
    started = []
    monkeypatch.setattr(
        panel, "start_script", lambda name, args=(), log=None, truncate=True: started.append((name, list(args), log, truncate))
    )
    monkeypatch.setattr(engine, "build_running", lambda: False)
    obj = mod.modsec_waf_main()
    obj.started, obj.module = started, mod
    return obj


def known(latest):
    with open(uc.state_path(), "w") as f:
        json.dump({"checked_at": int(time.time()), "ok": True, "latest": latest}, f)


def test_install_update_starts_only_the_known_newer_release(main, monkeypatch):
    assert not main.install_update({"version": NEW})["status"] and main.started == []  # nothing known
    known(NEW)
    assert not main.install_update({"version": "9.9.8"})["status"]  # not the release that was found
    known(main.module.VERSION)
    assert not main.install_update({"version": main.module.VERSION})["status"]  # not newer
    known(NEW)
    uc.dismiss(NEW)  # dismissing hides the banner, not the install
    r = main.install_update({"version": NEW})
    assert r["status"] and main.started == [("self_update.py", [NEW], su.log_file(), False)]  # a running log is kept


def test_install_update_needs_the_update_notice_on(main):
    known(NEW)
    with open(paths.CONFIG_FILE, "w") as f:
        json.dump({"update_check": False}, f)
    assert not main.install_update({"version": NEW})["status"] and main.started == []


def test_install_update_is_refused_while_busy(main, monkeypatch):
    known(NEW)
    monkeypatch.setattr(engine, "build_running", lambda: True)
    assert "engine build" in main.install_update({"version": NEW})["msg"]
    monkeypatch.setattr(engine, "build_running", lambda: False)
    monkeypatch.setattr(su, "running", lambda: True)
    assert "already running" in main.install_update({"version": NEW})["msg"]
    assert "plugin update" in main.install_engine({"what": "all"})["msg"] or not engine.apache_installed()
    assert main.started == []


def test_check_now_cooldown_and_off(main, monkeypatch):
    calls = []

    def fetch(url, headers):
        calls.append(url)
        return uc.Response(200, json.dumps({"tag_name": "v" + NEW, "draft": False, "prerelease": False}).encode())

    monkeypatch.setattr(uc, "https_get", fetch)
    with open(paths.CONFIG_FILE, "w") as f:
        json.dump({"update_check": False}, f)
    r = main.check_update({})
    assert not r["status"] and "off" in r["msg"] and calls == []  # no request while the notice is off
    os.remove(paths.CONFIG_FILE)
    uc.dismiss(NEW)
    r = main.check_update({})
    assert r["status"] and NEW in r["msg"] and r["update"]["update_available"] and len(calls) == 1  # dismissed: shown
    r = main.check_update({})
    assert not r["status"] and "less than a minute" in r["msg"] and len(calls) == 1  # cooldown
    assert uc.check_now(True, fetch, time.time() + uc.COOLDOWN + 1)["checked"] and len(calls) == 2


def test_check_now_skips_the_daily_interval_and_the_delay_but_not_a_running_check(box):
    calls = []

    def fetch(url, headers):
        calls.append(url)
        return uc.Response(500)

    now = 1_800_000_000.0
    uc.run(True, fetch, now, lambda s: None)
    r = uc.check_now(True, fetch, now + uc.COOLDOWN + 1)  # within the daily interval
    assert r["checked"] and "Could not check" in r["msg"] and len(calls) == 2
    with open(uc.state_path(), "w") as f:
        json.dump({"checked_at": now + 10 * 86400}, f)  # the clock was ahead: does not block the button
    assert uc.check_now(True, fetch, now)["checked"]
    with FileLock.get(uc.lock_path()).hold(0):
        import threading

        out = {}
        t = threading.Thread(target=lambda: out.update(uc.check_now(True, fetch, now + 9999)))
        t.start()
        t.join()
    assert out == {"checked": False, "msg": "A check is already running"}
