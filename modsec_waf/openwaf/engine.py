# SPDX-License-Identifier: Apache-2.0
"""Apply settings to Apache safely: generate -> swap -> `httpd -t` -> roll back on failure -> reload."""

from __future__ import annotations

import logging
import os
import re
import shutil
import time

from . import anon, config, generator, panel, paths, ratestate
from .util import LockTimeout, err, secure_root_dir, write_json_atomic, write_text_atomic

LOG = logging.getLogger("openwaf.engine")


def read_state(name: str) -> str:
    f = os.path.join(paths.STATE_DIR, name)
    try:
        with open(f) as fh:
            return fh.read().strip()
    except OSError:
        return ""


def write_json(path: str, data) -> None:
    write_json_atomic(path, data)


def apache_installed() -> bool:
    return os.path.exists(paths.HTTPD)


def module_installed() -> bool:
    return os.path.exists(paths.MODULE_SO)


def crs_installed() -> bool:
    return os.path.isdir(paths.CRS_DIR + "/rules")


def cleanup_held(ctx: dict) -> None:
    """Delete held list files that the new rules and the state no longer use - under the list-update lock, so a hold
    being written right now (its state not saved yet) is never deleted. Busy: skipped, the next apply cleans up."""
    try:
        with anon.lists_lock():
            anon.cleanup_held((ctx.get("anon_held") or {}).values())
    except LockTimeout:
        pass
    except OSError as e:
        LOG.warning("held lists not cleaned up: %s", e)


def build_running() -> bool:
    return panel.script_running("build_modsec.sh")


def httpd_signature() -> str:
    """Identifies the installed Apache build; changes when aaPanel reinstalls or upgrades Apache."""
    try:
        st = os.stat(paths.HTTPD)
        ver = panel.shell(paths.HTTPD + " -v 2>/dev/null | head -1").strip()
        return f"{ver}|{int(st.st_mtime)}|{st.st_size}"
    except OSError:
        return ""


def module_loaded() -> bool:
    if not apache_installed():
        return False
    return "security2_module" in panel.shell(paths.HTTPD + " -M 2>/dev/null | grep -i security2")


def configtest() -> tuple:
    out = panel.shell(paths.HTTPD + " -t 2>&1")
    return ("Syntax OK" in out), out.strip()


def crs_setup_version() -> int:
    try:
        with open(paths.CRS_DIR + "/crs-setup.conf.example") as f:
            m = re.search(r"setvar:tx\.crs_setup_version=(\d+)", f.read())
        if m:
            return int(m.group(1))
    except OSError:
        pass
    v = read_state("crs_version")
    try:
        return int(v.replace(".", "")[:4].ljust(3, "0"))
    except ValueError:
        return 400


def context() -> dict:
    rules_dir = paths.CRS_DIR + "/rules"
    custom = paths.CONF_DIR + "/custom.conf"

    def geo_nets(cc):
        f = f"{paths.GEO_DIR}/cc/{cc}.txt"
        try:
            with open(f) as fh:
                return [ln.strip() for ln in fh if ln.strip()]
        except OSError:
            return []

    custom_rules = None
    if os.path.exists(custom):
        with open(custom) as f:
            custom_rules = f.read()
    return {
        "conf_dir": paths.CONF_DIR,
        "data_dir": paths.DATA_DIR,
        "log_dir": paths.LOG_DIR,
        "crs_rules_dir": rules_dir,
        "crs_files": set(os.listdir(rules_dir)) if os.path.isdir(rules_dir) else set(),
        "unicode_map": os.path.exists(paths.CONF_DIR + "/unicode.mapping"),
        "crs_setup_version": crs_setup_version(),
        "modsec_version": read_state("modsec_version"),
        "custom_rules": custom_rules,
        "geo_nets": geo_nets,
        "anon_files": anon.available(),
        "anon_held": anon.held_available(),
    }


def _write_files(directory, files):
    os.makedirs(directory, exist_ok=True)
    for name, content in files.items():
        with open(os.path.join(directory, name), "w") as f:
            f.write(content)
        os.chmod(os.path.join(directory, name), 0o644)


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _set_file(path, content):
    """Write `content` atomically, or remove the file when content is None."""
    if content is None:
        if os.path.lexists(path):
            os.remove(path)
    else:
        write_text_atomic(path, content)


class _Swap:
    """Swap a freshly generated conf directory (plus the Apache include file and the site-modes map) into place and
    put everything back exactly as it was if anything fails before Apache has accepted the new configuration."""

    def __init__(self, new_dir):
        self.new_dir = new_dir
        self.bak_dir = paths.CONF_DIR + ".bak"
        self.include_before = _read(paths.INCLUDE_FILE)
        self.modes_before = _read(paths.MODES_FILE)
        self.moved_old = False
        self.moved_new = False

    def swap(self, include, modes):
        shutil.rmtree(self.bak_dir, ignore_errors=True)
        if os.path.exists(paths.CONF_DIR):
            os.rename(paths.CONF_DIR, self.bak_dir)
            self.moved_old = True
        os.rename(self.new_dir, paths.CONF_DIR)
        self.moved_new = True
        _set_file(paths.INCLUDE_FILE, include)
        write_json(paths.MODES_FILE, modes)

    def rollback(self):
        """Best effort, every step on its own: one failing step must not stop the others."""
        errors = []
        steps = [
            ("conf", self._restore_conf),
            ("include", lambda: _set_file(paths.INCLUDE_FILE, self.include_before)),
            ("site modes", lambda: _set_file(paths.MODES_FILE, self.modes_before)),
        ]
        for name, step in steps:
            try:
                step()
            except OSError as e:
                errors.append(f"{name}: {e}")
                LOG.error("rollback of %s failed: %s", name, e)
        shutil.rmtree(self.new_dir, ignore_errors=True)
        return errors

    def _restore_conf(self):
        if self.moved_new:
            shutil.rmtree(paths.CONF_DIR, ignore_errors=True)
        if self.moved_old:
            os.rename(self.bak_dir, paths.CONF_DIR)


def apply(cfg: dict, sites: dict | None = None, lock_timeout: float | None = None) -> dict:
    """Generate config, swap it in, test Apache, roll back on failure, reload. Returns {"status", "msg", "reloaded"}.

    Serialised with every other apply and settings change (config.lock), in this and other processes."""
    try:
        with config.lock(config.LOCK_TIMEOUT if lock_timeout is None else lock_timeout):
            return _apply(cfg, sites)
    except LockTimeout:
        return err("Another change is being applied right now - try again in a moment")


def apply_if_attached(lock_timeout: float | None = None) -> dict:
    """After a new module or rule set was switched in (lib/build_modsec.sh): load it at once if the WAF is attached to
    Apache - the generated rules depend on the installed versions, so regenerate, test, reload, roll back on failure.
    Not attached: nothing to load (status True, nothing reloaded); the next apply picks the new engine up.
    A failure says why: "rejected" (Apache's config test failed) or "busy" (the lock was not free in time)."""
    try:
        with config.lock(config.LOCK_TIMEOUT if lock_timeout is None else lock_timeout):
            if not os.path.exists(paths.INCLUDE_FILE):
                return {"status": True, "msg": "The WAF is not attached to Apache - nothing to load", "reloaded": False}
            return _apply(config.load(), None)
    except LockTimeout:
        return dict(err("Another change is being applied right now - try again in a moment"), busy=True)


def _apply(cfg, sites):
    if not apache_installed():
        return err("Apache is not installed")
    sites = panel.sites() if sites is None else sites
    for d in (paths.DATA_DIR + "/tmp", paths.DATA_DIR + "/data"):  # SecTmpDir / SecDataDir: written by Apache's children
        os.makedirs(d, exist_ok=True)
        panel.shell(f"chown www:www {d} 2>/dev/null; chmod 750 {d}")
    try:
        secure_root_dir(paths.LOG_DIR)  # root only: Apache's root parent opens audit.log, cron/panel write the others
    except OSError as e:
        LOG.error("log directory %s: %s", paths.LOG_DIR, e)
        return err(f"The log directory {paths.LOG_DIR} could not be secured: {e}")
    new_dir = paths.CONF_DIR + ".new"
    shutil.rmtree(new_dir, ignore_errors=True)
    try:
        ctx = context()
        rate_live = ratestate.live_keys(cfg)
        rate_removed, rate_dropped = ratestate.update(ratestate.load(), rate_live, time.time())
        ctx["removed_rate_keys"] = ratestate.pairs(rate_removed)
        _write_files(new_dir, generator.generate(cfg, sites, ctx))
        if ctx["unicode_map"]:
            shutil.copy(paths.CONF_DIR + "/unicode.mapping", new_dir + "/unicode.mapping")
        want_include = bool(cfg.get("enabled")) and module_installed() and crs_installed()
        include = generator.include_conf(paths.MODULE_SO, paths.CONF_DIR) if want_include else None
        modes = generator.site_modes(cfg, sites)
    except Exception as e:  # anything in generation: nothing has been touched yet
        shutil.rmtree(new_dir, ignore_errors=True)
        LOG.exception("config generation failed")
        return err(f"Config generation failed: {e}")
    swap = _Swap(new_dir)
    try:
        swap.swap(include, modes)
        ok_, out = configtest()
    except Exception as e:  # e.g. disk full, permissions: put the previous configuration back
        LOG.exception("applying the configuration failed")
        problems = swap.rollback()
        return err(
            f"Applying the configuration failed ({e}); the previous configuration was restored"
            + (" except: " + "; ".join(problems) if problems else "")
        )
    if not ok_:
        swap.rollback()
        return dict(err("Apache configuration test failed, changes were rolled back:\n" + out[-1500:]), rejected=True)
    cleanup_held(ctx)
    try:  # the counters these rules use, and the removed ones they delete (for the next apply)
        ratestate.save(rate_live, rate_removed, rate_dropped)
    except OSError as e:
        LOG.warning("rate limits: state not saved: %s", e)
    reloaded = False
    if want_include or swap.include_before != include:
        panel.reload_apache()
        if swap.include_before is None and include is not None:
            # ModSecurity 2 does not create its global (audit log) mutexes when it is first loaded by a graceful
            # reload ("Audit log: Global mutex was not created"); a second reload fixes that.
            time.sleep(2)
            panel.reload_apache()
        reloaded = True
    return {"status": True, "msg": "ok", "reloaded": reloaded}


def clear_rate_counters() -> int:
    """Delete ModSecurity's persistent collections of the rate limits (counters and bans). Returns files removed."""
    d = paths.DATA_DIR + "/data"
    n = 0
    for fn in os.listdir(d) if os.path.isdir(d) else []:
        # <apache user>-<collection>: ip (OpenWAF <= 1.7); <webappid>_RESOURCE / _SESSION / _USER (since 1.8);
        # resource, global (1.8 development builds)
        if re.match(r"^[\w\-]+-(?:ip|global|resource|[\w\-]+_(?:resource|session|user))\.(dir|pag)$", fn, re.I):
            os.remove(os.path.join(d, fn))
            n += 1
    return n


def apache_running() -> bool:
    # "[/]..." keeps pgrep from matching the shell that runs it
    return bool(panel.shell(f"pgrep -f '[{paths.HTTPD[0]}]{paths.HTTPD[1:]}' || true").strip())


def ensure_apache_running() -> bool:
    """Start Apache if it is not running (e.g. it crashed while an incompatible module was loaded)."""
    if apache_running():
        return True
    if os.path.exists("/etc/init.d/httpd"):
        panel.shell("/etc/init.d/httpd start >/dev/null 2>&1")
    else:
        panel.shell(paths.APACHE + "/bin/apachectl -k start >/dev/null 2>&1")
    time.sleep(2)
    return apache_running()


def detach() -> bool:
    """Emergency: take the WAF out of Apache so the sites keep running (used when Apache rejects the module)."""
    if not os.path.exists(paths.INCLUDE_FILE):
        return False
    os.remove(paths.INCLUDE_FILE)
    if configtest()[0]:
        if apache_running():
            panel.reload_apache()
        ensure_apache_running()
    return True


def apache_error_log() -> str:
    try:
        with open(paths.APACHE + "/conf/httpd.conf") as f:
            m = re.search(r'^\s*ErrorLog\s+"?([^"\s]+)', f.read(), re.M)
        if m:
            p = m.group(1)
            return p if p.startswith("/") else paths.APACHE + "/" + p
    except OSError:
        pass
    return "/www/wwwlogs/error_log"
