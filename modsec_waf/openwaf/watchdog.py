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
  * ModSecurity could not store a rate-limit record ("collection_store: Failed to write to DBM file" in an Apache
    error log)                             -> counted for the Rate limiting page (rate_store_errors)
"""

from __future__ import annotations

import glob
import logging
import os
import re
import time

from . import VERSION, config, engine, panel, paths
from .util import LockTimeout, open_nofollow, read_json, write_json_atomic

LOG = logging.getLogger("openwaf.watchdog")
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
        try:
            scan_rate_store_errors(now)
        except OSError as e:
            LOG.warning("rate-limit store errors: error logs not scanned: %s", e)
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


# ---------------------------------------------------------------- rate-limit records that could not be stored

RATE_STORE_FILE = "rate_store_errors.json"
SCAN_CHUNK = 4 * 1024 * 1024  # error-log bytes read at a time
SCAN_MAX_BYTES = 1024 * 1024 * 1024  # new bytes scanned per file and run; anything beyond is skipped AND reported


def _store_error_re() -> re.Pattern:
    """ModSecurity's own line - Apache's bracketed prefix fields, then the message naming one of OUR collection files.
    The hostname / uri fields that follow carry client text and are never looked at."""
    data = re.escape(paths.DATA_DIR.rstrip("/") + "/data/")
    return re.compile(
        rb"^(?:\[[^\]\n]*\] )+ModSecurity: collection_(?:store|retrieve(?:_ex)?): Failed to (?:write to|access) DBM file \""
        + data.encode()
        + rb'[\w.\-]+": '
    )


def _error_logs() -> list:
    found = set(glob.glob(os.path.join(paths.WWWLOGS, "*error_log")))
    main = engine.apache_error_log()
    if main:
        found.add(main)
    return sorted(found)


def scan_rate_store_errors(now: int | None = None, files: list | None = None) -> int:
    """Count new "could not store a rate-limit record" lines in the Apache error logs since the last scan. A file seen
    for the first time is read from its end (old lines are not counted); a rotated / truncated one from its start.
    Returns the number of new lines."""
    now = now or int(time.time())
    path = os.path.join(paths.STATE_DIR, RATE_STORE_FILE)
    st = read_json(path)
    offsets = st.get("offsets") if isinstance(st.get("offsets"), dict) else {}
    rx = _store_error_re()
    new = skipped = 0
    seen = {}
    for f in files if files is not None else _error_logs():
        try:
            fd = open_nofollow(f, os.O_RDONLY)
        except OSError:
            continue
        with os.fdopen(fd, "rb") as fh:
            info = os.fstat(fh.fileno())
            prev = offsets.get(f)
            if not (isinstance(prev, list) and len(prev) == 2 and all(isinstance(x, int) for x in prev)):
                seen[f] = [info.st_ino, info.st_size]  # first time: start at the end
                continue
            start = prev[1] if prev[0] == info.st_ino and prev[1] <= info.st_size else 0
            if info.st_size - start > SCAN_MAX_BYTES:  # far more than any minute of real logging: say so
                skipped += info.st_size - SCAN_MAX_BYTES - start
                start = info.st_size - SCAN_MAX_BYTES
            fh.seek(start)
            pos, tail = start, b""
            while pos < info.st_size:
                chunk = fh.read(min(SCAN_CHUNK, info.st_size - pos))
                if not chunk:
                    break
                pos += len(chunk)
                data = tail + chunk
                cut = data.rfind(b"\n") + 1  # a line split between chunks is completed by the next one
                for line in data[:cut].split(b"\n"):
                    if rx.match(line):
                        new += 1
                tail = data[cut:]
            seen[f] = [info.st_ino, pos - len(tail)]  # a partly written last line is read next time
    st["offsets"] = seen
    if new:
        st["count"] = int(st.get("count") or 0) + new
        st["first"] = st.get("first") or now
        st["last"] = now
    if skipped:
        st["skipped_bytes"] = int(st.get("skipped_bytes") or 0) + skipped
        st["last"] = now
    write_json_atomic(path, st)
    return new


def rate_store_errors() -> dict | None:
    """{"count", "first", "last", "skipped_bytes"}: rate-limit records that could not be stored (or read) since the last
    reset, and error-log bytes that were too many to scan (their errors are unknown); None when there is nothing."""
    st = read_json(os.path.join(paths.STATE_DIR, RATE_STORE_FILE))
    if not st.get("count") and not st.get("skipped_bytes"):
        return None
    return {
        "count": int(st.get("count") or 0),
        "first": st.get("first"),
        "last": st.get("last"),
        "skipped_bytes": int(st.get("skipped_bytes") or 0),
    }


def clear_rate_store_errors() -> None:
    path = os.path.join(paths.STATE_DIR, RATE_STORE_FILE)
    st = read_json(path)
    for k in ("count", "first", "last", "skipped_bytes"):
        st.pop(k, None)
    write_json_atomic(path, st)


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
