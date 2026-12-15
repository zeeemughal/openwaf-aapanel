# SPDX-License-Identifier: Apache-2.0
"""Keep the WAF working across Apache reinstalls/upgrades from the aaPanel App Store.

Runs every minute from cron (lib/watchdog.py):
  * module file gone (Apache reinstalled)  -> problem "module_missing", rebuild automatically
  * Apache binary changed (upgraded)       -> if `httpd -t` now fails, detach the WAF so sites keep running,
                                              then rebuild the module against the new Apache
  * include file gone while enabled        -> re-apply the configuration
  * after a successful rebuild             -> re-apply (re-attach) and clear the problem
  * plugin upgraded (new VERSION)          -> re-apply once, so the new rule generator takes effect at once
                                              (not only at the next settings change or daily list update)
"""

from __future__ import annotations

import os
import time

from . import VERSION, config, engine, panel, paths
from .util import LockTimeout, read_json

REBUILD_EVERY = 1800  # seconds between automatic rebuild attempts

MESSAGES = {
    "module_missing": "Apache was reinstalled and the ModSecurity module is missing - protection is OFF until it is rebuilt.",
    "apache_changed": "Apache was upgraded - the ModSecurity module is being rebuilt for the new version.",
    "detached": "Apache would not accept the old ModSecurity module after an upgrade, so the WAF was detached to keep "
    "your sites online - protection is OFF until the module is rebuilt.",
    "apply_failed": "The WAF configuration could not be re-applied - open Settings and click 'Test Apache config'.",
    "apache_missing": "Apache is not installed.",
}


def _sites_signature():
    try:
        sites = panel.sites()
    except Exception:
        return None
    return "|".join("{}={}".format(n, ",".join(sorted(s.get("domains", [])))) for n, s in sorted(sites.items()))


def panel_installer_running() -> bool:
    """aaPanel's App Store installer (install_soft.sh / apache.sh) is busy, e.g. reinstalling Apache."""
    return bool(panel.shell("pgrep -f '[i]nstall_soft.sh|/install/[a]pache.sh|[a]pache.sh install' || true").strip())


def _start_rebuild(st, now):
    if engine.build_running():
        return
    panel.start_script("build_modsec.sh", ["module"], log=paths.BUILD_LOG)
    st["last_rebuild"] = now
    panel.write_log("Rebuilding the ModSecurity module after an Apache change")


def _set(st, problem, now):
    if st.get("problem") != problem:
        st["problem"] = problem
        st["since"] = now
        if problem:
            panel.write_log("Watchdog: " + MESSAGES.get(problem, problem))


def run(now: int | None = None) -> dict | None:
    """One watchdog pass. Skipped (returns None) while the panel or an update is changing / applying settings."""
    try:
        with config.lock(timeout=0):
            return _run(now)
    except LockTimeout:
        return None


def _run(now=None):
    now = now or int(time.time())
    st = read_json(paths.ENGINE_STATE)
    cfg = config.load()
    try:
        if not engine.apache_installed():
            _set(st, "apache_missing", now)
            return st
        if not cfg.get("enabled"):
            _set(st, None, now)
            return st
        switched = config.expire_monitors(cfg, now)
        if switched:
            config.save(cfg)
            engine.apply(cfg)
            panel.write_log("Monitor period ended, switched to Protection: " + ", ".join(switched))
            st["monitor_switched"] = {"time": now, "what": switched}
        if engine.build_running() or panel_installer_running():
            return st  # wait until aaPanel has finished (re)installing Apache before touching anything
        sig_now = engine.httpd_signature()
        sig_built = engine.read_state("httpd_sig_built")
        # installs from before the watchdog existed: trust the current pairing if Apache accepts it
        if engine.module_installed() and not sig_built and engine.configtest()[0]:
            with open(os.path.join(paths.STATE_DIR, "httpd_sig_built"), "w") as f:
                f.write(sig_now)
            sig_built = sig_now

        if not engine.module_installed():
            _set(st, "module_missing", now)
        elif sig_built and sig_now != sig_built:
            if os.path.exists(paths.INCLUDE_FILE) and not engine.configtest()[0]:
                engine.detach()
                _set(st, "detached", now)
            elif st.get("problem") != "detached":
                _set(st, "apache_changed", now)
        else:
            # healthy pairing of Apache + module.
            # Per-site rules list each site's domains, so re-apply when sites/domains change in aaPanel
            # (e.g. a domain added to a site that has its own mode).
            sites_sig = _sites_signature()
            sites_changed = sites_sig is not None and st.get("sites_sig") not in (None, sites_sig)
            if sites_sig is not None:
                st["sites_sig"] = sites_sig
            upgraded = st.get("applied_version") != VERSION
            if st.get("problem") or not os.path.exists(paths.INCLUDE_FILE) or sites_changed or upgraded:
                r = engine.apply(cfg)
                if r.get("status"):
                    if upgraded:
                        panel.write_log(f"Watchdog: configuration regenerated for OpenWAF {VERSION}")
                        st["applied_version"] = VERSION
                    if st.get("problem"):
                        panel.write_log("Watchdog: protection restored")
                        st["recovered"] = now
                    _set(st, None, now)
                else:
                    _set(st, "apply_failed", now)
            return st

        if st.get("problem") in ("module_missing", "apache_changed", "detached") and cfg.get("auto_rebuild", True):
            last = int(st.get("last_rebuild") or 0)
            # rebuild at once for a new problem; retry the same problem at most every REBUILD_EVERY seconds
            if last < int(st.get("since") or 0) or now - last >= REBUILD_EVERY:
                _start_rebuild(st, now)
        return st
    finally:
        engine.write_json(paths.ENGINE_STATE, st)


def status() -> dict:
    st = read_json(paths.ENGINE_STATE)
    p = st.get("problem")
    return {
        "problem": p,
        "problem_msg": MESSAGES.get(p, "") if p else "",
        "since": st.get("since"),
        "last_rebuild": st.get("last_rebuild"),
        "recovered": st.get("recovered"),
    }
