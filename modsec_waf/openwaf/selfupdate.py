# SPDX-License-Identifier: Apache-2.0
"""Install a newer OpenWAF release, when an admin clicks "Install update" (never by itself: the daily update check only
shows a notice). The steps are the manual upgrade's, run by lib/self_update.py in its own process (the code replaces
itself, and the panel request returns at once):

1. Download modsec_waf-X.Y.Z.zip and its .sha256 from the release on GitHub. The URLs are built here from the
   version (only one strictly newer than the installed one); TLS is verified with the plugin's CA context; redirects
   are followed only to GitHub's own hosts; both files have a size cap.
2. Check the zip's SHA-256 against the .sha256 file, then check every entry before extracting it (only regular files
   and folders under modsec_waf/, no absolute paths, no `..`, no links) into a root-only staging folder, and that it
   holds the expected version.
3. Under the plugin's lock: back up the plugin folder, config.json, conf/, state/, the event database, the Apache
   include and the cron file to <data>/backups/<time>-<installed version>/ (root only; after a successful update
   the last two are kept; RESTORE.txt says how to go back), copy the new files over the plugin folder (files 600,
   folders 700), then run `install.sh install`.

If anything fails before the copy, nothing has changed. If the copy or install.sh fails, the result says so with the
backup to restore from (no automatic rollback). The .sha256 comes from the same release as the zip: it detects a broken
download, not a tampered release - the same trust as downloading the zip by hand.

Progress: logs/update.log; result: state/update_install.json (shown in Settings).
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from typing import Callable

from . import VERSION, config, panel, paths, updatecheck
from .util import FileLock, LockTimeout, log, read_json, secure_root_dir, write_json_atomic

DOWNLOAD = "https://github.com/" + updatecheck.REPO + "/releases/download/v{v}/modsec_waf-{v}.zip"
# where GitHub sends release downloads (github.com redirects to its asset host)
ASSET_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
USER_AGENT = updatecheck.USER_AGENT
TIMEOUT = 120.0  # seconds per download
ZIP_MAX = 8 * 1024 * 1024  # a release zip is ~200 KB
SHA_MAX = 1024
UNZIPPED_MAX = 64 * 1024 * 1024
ENTRIES_MAX = 2000
INSTALL_TIMEOUT = 600
LOCK_WAIT = 300.0  # seconds to wait for another change / apply to finish (like lib/build_modsec.sh)
KEEP = 2  # backups kept
CRON_FILE = "/etc/cron.d/modsec_waf"
SCRIPT = "self_update.py"
SHA_RE = re.compile(r"\A([0-9a-f]{64})(?:[ \t]+\*?([^\s]+))?[ \t]*\r?\n?\Z", re.ASCII)
VERSION_LINE = re.compile(r'^VERSION = "([0-9.]+)"$', re.M)

Fetcher = Callable[[str, dict], updatecheck.Response]


class UpdateError(Exception):
    """A failed step; the message is ours (never text from the server)."""


def asset_urls(version: str) -> tuple:
    """(zip URL, .sha256 URL) of a release, built here from a validated version."""
    if not updatecheck.parse_version(version):
        raise ValueError(f"not a version: {version!r}")
    zip_url = DOWNLOAD.format(v=version)
    return zip_url, zip_url + ".sha256"


def is_newer(version: str, current: str) -> bool:
    new, cur = updatecheck.parse_version(version), updatecheck.parse_version(current)
    return bool(new and cur and new > cur)


def state_file() -> str:
    return os.path.join(paths.STATE_DIR, "update_install.json")


def lock_file() -> str:
    return os.path.join(paths.STATE_DIR, "update_install.lock")


def backup_root() -> str:
    return os.path.join(paths.DATA_DIR, "backups")


def staging_root() -> str:
    return os.path.join(paths.DATA_DIR, "update")


def log_file() -> str:
    return os.path.join(paths.LOG_DIR, "update.log")


def running() -> bool:
    return panel.script_running(SCRIPT)


def last_result() -> dict:
    """The last install (for Settings): status running / done / failed, versions, message, backup. {} if none."""
    st = read_json(state_file())
    if not isinstance(st, dict) or st.get("status") not in ("running", "done", "failed"):
        return {}
    out: dict = {k: str(st.get(k) or "")[:600] for k in ("status", "version", "from", "msg", "backup")}
    t = st.get("time")
    out["time"] = int(t) if isinstance(t, (int, float)) and not isinstance(t, bool) and 0 <= t < 2**53 else 0
    out["running"] = running()
    if out["status"] == "running" and not out["running"]:  # the process ended without a result (killed, reboot)
        out["status"] = "failed"
        last = out["msg"] or "-"
        out["msg"] = f"The update stopped before it finished (last step: {last}). See Settings > Logs > Plugin update."
        if st.get("copied") is True:
            out["msg"] += " " + partly_updated(out["from"], out["backup"], st.get("stage") == "install")
    return out


def partly_updated(current: str, backup_dir: str, files_copied: bool) -> str:
    """What to do after a failure once the copy started. While the copy runs the files are a mix: restore the backup
    (or click Install again if it is still offered). Once all files are in place, running install.sh again also works."""
    restore = (
        f"restore {current} from the backup {backup_dir} (named after the version it was taken from; see RESTORE.txt "
        "there)"
    )
    if files_copied:
        return f"The plugin may be partly updated: run `bash {paths.PLUGIN_DIR}/install.sh install` again, or {restore}."
    return f"The plugin files may be partly copied: {restore}, or click Install again if it is still offered."


def _save(**state) -> None:
    state["time"] = int(time.time())
    with contextlib.suppress(OSError):
        write_json_atomic(state_file(), state, mode=0o600)


# ---------------------------------------------------------------- download and checks


def _download(url: str, cap: int, fetcher: Fetcher | None) -> bytes:
    try:
        if fetcher is None:
            r = updatecheck.https_get(url, {"User-Agent": USER_AGENT}, timeout=TIMEOUT, cap=cap, hosts=ASSET_HOSTS)
        else:
            r = fetcher(url, {"User-Agent": USER_AGENT})
    except updatecheck.CheckError as e:
        raise UpdateError(f"download failed: {e}") from None
    except (OSError, ValueError) as e:
        raise UpdateError(f"download failed: network error ({type(getattr(e, 'reason', None) or e).__name__})") from None
    if r.status != 200:
        raise UpdateError(f"download failed (HTTP {int(r.status)})")
    if len(r.body) > cap:
        raise UpdateError("download failed: answer too large")
    return r.body


def parse_sha(text: bytes, name: str) -> str:
    """The SHA-256 from a `sha256sum` / `shasum -a 256` line for file `name`."""
    try:
        m = SHA_RE.match(text.decode("ascii"))
    except UnicodeDecodeError:
        m = None
    if not m or (m.group(2) and m.group(2) != name):
        raise UpdateError("the .sha256 file is not a SHA-256 line for " + name)
    return m.group(1)


def check_zip(zf: zipfile.ZipFile) -> list:
    """The entries to extract; UpdateError for anything that is not a plain file or folder under modsec_waf/."""
    infos = zf.infolist()
    if len(infos) > ENTRIES_MAX:
        raise UpdateError("the zip has too many entries")
    total = 0
    for i in infos:
        name = i.filename
        parts = name.rstrip("/").split("/")
        if (
            name.startswith("/")
            or "\\" in name
            or "\0" in name
            or ":" in name
            or parts[0] != "modsec_waf"
            or any(p in ("", ".", "..") for p in parts)
        ):
            raise UpdateError(f"unexpected path in the zip: {name[:100]!r}")
        mode = (i.external_attr >> 16) & 0o170000
        if i.is_dir():
            if mode not in (0, stat.S_IFDIR):
                raise UpdateError(f"unexpected entry type in the zip: {name[:100]!r}")
        elif mode not in (0, stat.S_IFREG):  # a link, device, ... (0 = made without Unix attributes)
            raise UpdateError(f"not a regular file in the zip: {name[:100]!r}")
        total += i.file_size
        if total > UNZIPPED_MAX:
            raise UpdateError("the zip is too large when extracted")
    return infos


def extract(data: bytes, dest: str, version: str) -> str:
    """Check and extract the release zip into `dest` (empty); returns the path of the new plugin folder."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise UpdateError("the download is not a zip file") from None
    with zf:
        infos = check_zip(zf)
        for i in infos:
            target = os.path.join(dest, *i.filename.rstrip("/").split("/"))
            if i.is_dir():
                os.makedirs(target, mode=0o700, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target), mode=0o700, exist_ok=True)
            written = 0
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as out, zf.open(i) as src:
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > i.file_size:  # more than the entry says: damaged or crafted
                        raise UpdateError("the zip is damaged")
                    out.write(chunk)
    root = os.path.join(dest, "modsec_waf")
    try:
        with open(os.path.join(root, "info.json"), encoding="utf-8") as f:
            info_version = json.load(f).get("versions")
        with open(os.path.join(root, "openwaf", "__init__.py"), encoding="utf-8") as f:
            m = VERSION_LINE.search(f.read())
    except (OSError, ValueError, AttributeError):
        raise UpdateError("the zip is not an OpenWAF plugin") from None
    if not os.path.isfile(os.path.join(root, "modsec_waf_main.py")) or not os.path.isfile(os.path.join(root, "install.sh")):
        raise UpdateError("the zip is not an OpenWAF plugin")
    if info_version != version or not m or m.group(1) != version:
        raise UpdateError(f"the zip does not hold version {version}")
    return root


# ---------------------------------------------------------------- backup and copy


def _size(path: str) -> int:
    if os.path.isfile(path):
        return os.path.getsize(path)
    total = 0
    for top, _dirs, files in os.walk(path):
        for f in files:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(top, f)).st_size
    return total


def _db_files() -> list:
    d = os.path.dirname(paths.DB_FILE)
    with contextlib.suppress(OSError):
        return sorted(os.path.join(d, f) for f in os.listdir(d) if f.endswith(".db"))
    return []


def backup(current: str, version: str) -> str:
    """Copy everything an upgrade may change; returns the backup folder (UpdateError: nothing was kept)."""
    secure_root_dir(backup_root(), 0o700)
    sources = [
        ("plugin", paths.PLUGIN_DIR),
        ("config.json", paths.CONFIG_FILE),
        ("conf", paths.CONF_DIR),
        ("state", paths.STATE_DIR),
        ("apache-include.conf", paths.INCLUDE_FILE),
        ("cron", CRON_FILE),
    ]
    dbs = _db_files()
    need = sum(_size(p) for _n, p in sources if os.path.exists(p)) + sum(_size(p) for p in dbs)
    st = os.statvfs(backup_root())
    if need + 50 * 1024 * 1024 > st.f_bavail * st.f_frsize:
        raise UpdateError(f"not enough free disk space for the backup ({need // 1048576 + 50} MB needed)")
    dest = os.path.join(backup_root(), time.strftime("%Y%m%d-%H%M%S") + "-" + current)
    if os.path.exists(dest):
        raise UpdateError("a backup with this name already exists - try again in a second")
    os.mkdir(dest, 0o700)
    try:
        for name, src in sources:
            if os.path.isdir(src) and not os.path.islink(src):
                shutil.copytree(src, os.path.join(dest, name), symlinks=True, ignore=shutil.ignore_patterns("*.lock"))
            elif os.path.isfile(src):
                shutil.copy2(src, os.path.join(dest, name))
        if dbs:
            os.mkdir(os.path.join(dest, "db"), 0o700)
        for db in dbs:
            _copy_db(db, os.path.join(dest, "db", os.path.basename(db)))
        with open(os.path.join(dest, "RESTORE.txt"), "w", encoding="utf-8") as f:
            f.write(restore_text(dest, current, version))
    except (OSError, shutil.Error, sqlite3.Error) as e:
        shutil.rmtree(dest, ignore_errors=True)
        raise UpdateError(f"backup failed ({type(e).__name__}: {e})") from None
    return dest


def _copy_db(src: str, dst: str) -> None:
    """A consistent copy (sqlite's backup API) while the collector may be writing."""
    with contextlib.closing(sqlite3.connect(f"file:{src}?mode=ro", uri=True)) as a, contextlib.closing(sqlite3.connect(dst)) as b:
        a.backup(b)


def restore_text(dest: str, current: str, version: str) -> str:
    return (
        f"OpenWAF backup taken before the update from {current} to {version} (the folder is named after {current}, the\n"
        "version it holds).\n"
        f"To go back to {current}, as root:\n"
        f"  cp -a {dest}/plugin/. {paths.PLUGIN_DIR}/\n"
        f"  cp -a {dest}/config.json {paths.CONFIG_FILE}\n"
        f"  cp -a {dest}/conf/. {paths.CONF_DIR}/\n"
        f"  bash {paths.PLUGIN_DIR}/install.sh install\n"
        "(skip config.json if this backup has none). The event database and state are in db/ and state/: copy them\n"
        "back only if needed.\n"
        "Backups of failed updates are kept until an update succeeds; then the last two are kept.\n"
    )


def prune_backups(keep: int = KEEP) -> None:
    """Keep the newest `keep` backups. Called only after a successful update: failed retries never remove the backup
    of the version that last worked."""
    with contextlib.suppress(OSError):
        names = sorted(n for n in os.listdir(backup_root()) if re.match(r"\A[0-9]{8}-[0-9]{6}-", n))
        for n in names[:-keep] if keep else names:
            shutil.rmtree(os.path.join(backup_root(), n), ignore_errors=True)


def copy_plugin(src: str, dst: str) -> None:
    """Copy the new plugin files over the plugin folder: each file through a temp file + rename (never written through
    a link, fresh mtime so the panel reloads the code), files 600, folders 700, like the panel's import."""
    if os.path.islink(dst) or not os.path.isdir(dst):
        raise UpdateError(f"{dst} is not a folder")
    for top, _dirs, files in os.walk(src):
        rel = os.path.relpath(top, src)
        d = dst if rel == "." else os.path.join(dst, rel)
        if os.path.islink(d) or (os.path.exists(d) and not os.path.isdir(d)):
            raise UpdateError(f"{d} is not a folder")
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
        for name in files:
            fd, tmp = tempfile.mkstemp(dir=d, prefix=".openwaf-new-")
            try:
                with os.fdopen(fd, "wb") as out, open(os.path.join(top, name), "rb") as inp:
                    shutil.copyfileobj(inp, out)
                os.chmod(tmp, 0o600)
                os.replace(tmp, os.path.join(d, name))
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)
                raise
    for top, dirs, _files in os.walk(dst):
        for name in list(dirs):
            if name == "__pycache__":
                shutil.rmtree(os.path.join(top, name), ignore_errors=True)
                dirs.remove(name)


def remove_leftovers() -> None:
    """Temp files of a copy that was interrupted (killed, reboot)."""
    for top, _dirs, files in os.walk(paths.PLUGIN_DIR):
        for name in files:
            if name.startswith(".openwaf-new-"):
                with contextlib.suppress(OSError):
                    os.unlink(os.path.join(top, name))


def installed_version() -> str:
    try:
        with open(os.path.join(paths.PLUGIN_DIR, "openwaf", "__init__.py"), encoding="utf-8") as f:
            m = VERSION_LINE.search(f.read())
    except OSError:
        return ""
    return m.group(1) if m else ""


# ---------------------------------------------------------------- the whole update


def install(version: str, fetcher: Fetcher | None = None, current: str = VERSION, new_log: bool = False) -> dict:
    """Run the update to `version` (lib/self_update.py). Returns the final state; never raises for a failed step.
    A second run while one is running ends at once without touching the state or the log (`new_log`: the log on
    stdout is emptied only once this run holds the update lock)."""
    try:
        with FileLock.get(lock_file()).hold(0):
            if new_log:
                with contextlib.suppress(OSError, ValueError):
                    sys.stdout.flush()
                    os.ftruncate(sys.stdout.fileno(), 0)
            return _install(version, fetcher, current)
    except LockTimeout:
        log("Another plugin update is running - this one ends")
        return {"status": "busy"}


def _install(version: str, fetcher: Fetcher | None, current: str) -> dict:
    base: dict = {"version": version, "from": current, "backup": "", "copied": False}

    def step(msg: str) -> None:
        log(msg)
        _save(status="running", msg=msg, **base)

    staging = ""
    try:
        remove_leftovers()
        if not is_newer(version, current):
            raise UpdateError(f"{version} is not newer than the installed {current}")
        zip_url, sha_url = asset_urls(version)
        name = zip_url.rsplit("/", 1)[1]
        step(f"Downloading {name} and its .sha256 from the GitHub release v{version}")
        want = parse_sha(_download(sha_url, SHA_MAX, fetcher), name)
        data = _download(zip_url, ZIP_MAX, fetcher)
        got = hashlib.sha256(data).hexdigest()
        if got != want:
            raise UpdateError(f"SHA-256 mismatch: the download is {got}, the release says {want}")
        log(f"SHA-256 OK: {got}")
        shutil.rmtree(staging_root(), ignore_errors=True)  # leftovers of an interrupted run (we hold the update lock)
        secure_root_dir(staging_root(), 0o700)
        staging = tempfile.mkdtemp(dir=staging_root(), prefix="v" + version + "-")
        new_plugin = extract(data, staging, version)
        step("The zip checks passed; waiting for other changes to finish")
        with config.lock(LOCK_WAIT):
            if panel.script_running("build_modsec.sh"):
                raise UpdateError("an engine build is running - try again when it is done")
            step("Backing up the plugin, its settings, state and event database")
            base["backup"] = backup(current, version)
            log(f"Backup: {base['backup']}")
            base["copied"] = True
            step(f"Copying OpenWAF {version} into {paths.PLUGIN_DIR}")
            copy_plugin(new_plugin, paths.PLUGIN_DIR)
            base["stage"] = "install"
            step("Running install.sh install")
            sys.stdout.flush()
            r = subprocess.run(
                ["bash", os.path.join(paths.PLUGIN_DIR, "install.sh"), "install"],
                stdin=subprocess.DEVNULL,
                cwd="/",
                timeout=INSTALL_TIMEOUT,
                check=False,
            )
            if r.returncode != 0:
                raise UpdateError(f"install.sh install failed (exit code {r.returncode})")
        now = installed_version()
        if now != version:
            raise UpdateError(f"after the copy the plugin reports version {now or 'unknown'}")
    except LockTimeout:
        return _failed(base, "another change is being applied - try again in a few minutes")
    except UpdateError as e:
        return _failed(base, str(e))
    except Exception as e:  # noqa: BLE001 - always end with a result the admin can see
        return _failed(base, f"{type(e).__name__}: {e}")
    finally:
        if staging:
            shutil.rmtree(staging, ignore_errors=True)
    msg = (
        f"OpenWAF {version} installed (backup of {current}: {base['backup']}). The engine version check continues in "
        "the background (Settings > Logs > Engine build); the configuration is applied again within a minute. "
        "Reload this page."
    )
    prune_backups()  # only now: the new version works, so older backups may go
    log(msg)
    panel.write_log(f"Plugin updated from {current} to {version} (backup {base['backup']})")
    final = dict(base, status="done", msg=msg)
    _save(**final)
    return final


def _failed(base: dict, why: str) -> dict:
    if base["copied"]:
        hint = partly_updated(base["from"], base["backup"], base.get("stage") == "install")
        msg = f"Update to {base['version']} FAILED after the copy started: {why}. {hint}"
    else:
        msg = f"Update to {base['version']} failed, nothing was changed: {why}"
    log(msg)
    panel.write_log(msg)
    final = dict(base, status="failed", msg=msg)
    _save(**final)
    return final


def main(argv: list) -> int:
    if len(argv) != 2:
        print("usage: self_update.py X.Y.Z")
        return 2
    r = install(argv[1], new_log=True)
    return 0 if r.get("status") in ("done", "busy") else 1
