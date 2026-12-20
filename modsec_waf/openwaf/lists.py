# SPDX-License-Identifier: Apache-2.0
"""Daily list update: the country database and the Tor / VPN / datacenter lists, then ONE re-apply.

Up to 1.6 the country database (04:23) and the network lists (04:41) were two cron jobs that each re-applied the
configuration and reloaded Apache. lib/lists.py (04:23) runs both and re-applies once - and only when a list in use
changed. The two logs stay as they were (Settings -> Logs): geo.log and anon.log.

The panel's "Update now" buttons still run lib/geo.py / lib/anon.py on their own (they re-apply themselves), and so
does an old cron file: /etc/cron.d/modsec_waf is rewritten only by `install.sh install`.
"""

from __future__ import annotations

import json
import os
import time

from . import anon, config, engine, geo, panel, paths, updatecheck
from .util import LockTimeout, log, to_bool, open_log, read_json, redirect_output, tls_source, write_json_atomic


def _note(path: str, msg: str) -> None:
    """Append a log line to another log file (best effort)."""
    try:
        fd = open_log(path)
        try:
            os.write(fd, "[{}] {}\n".format(time.strftime("%F %T"), msg).encode())
        finally:
            os.close(fd)
    except OSError:
        pass


def anon_needs_apply(cfg: dict, changed: list) -> bool:
    """Does a change of these lists change the generated rules? (only lists that the rules reference)"""
    a = cfg.get("anon") or {}
    if not anon.in_use(cfg):
        return False
    used = [c for c in anon.CATEGORIES if (a.get("categories") or {}).get(c, "off") != "off"]
    if a.get("allow_crawlers", True):
        used.append("crawlers")
    if a.get("allow_relay", True):
        used.append("relay")
    return any(c in used for c in changed)


def held_needs_apply(cfg: dict, held_changed: list) -> bool:
    """A held update that monitor-mode rules use appeared, changed or ended."""
    cats = (cfg.get("anon") or {}).get("categories") or {}
    return any(cats.get(c) == "monitor" for c in held_changed)


def pending_file() -> str:
    return paths.STATE_DIR + "/lists_pending.json"


def _set_pending(why: list) -> None:
    """Remember a re-apply that is still owed (the lists on disk are new, the generated config is not)."""
    try:
        if why:
            write_json_atomic(pending_file(), {"why": why})
        elif os.path.exists(pending_file()):
            os.remove(pending_file())
    except OSError:
        pass


def update() -> list:
    """Run both updates and re-apply once (one list update at a time: anon.lists_lock). Returns why the configuration
    was re-applied ([] = not needed)."""
    redirect_output(paths.GEO_LOG)
    try:
        with anon.lists_lock():
            return _update()
    except LockTimeout:
        log("Another list update is running - this one is skipped (the next daily run picks the lists up)")
        return []


def _update() -> list:
    source = config.load().get("geo_source", "dbip")
    log("HTTPS downloads use the CA certificates from " + tls_source())
    geo_changed = False
    try:
        geo_changed = geo.update(source)
        geo.write_error("")
        log("Done")
    except Exception as e:
        geo.write_error("{}: {}".format(geo.SOURCES.get(source, {}).get("name", source), e))
        log(f"ERROR: {e} - the country database in use was kept")
    redirect_output(paths.ANON_LOG)
    log("HTTPS downloads use the CA certificates from " + tls_source())
    changed: list = []
    held_changed: list = []
    anon.update(changed=changed, held_changed=held_changed)
    why: list = []
    pending = read_json(pending_file()).get("why") or []  # a re-apply that was skipped or failed last time
    try:
        cfg = config.load()  # what is in use decides whether a re-apply is owed (also when the lock is busy)
        sites = panel.sites()
        if geo_changed and geo.in_use(cfg, sites):
            why.append("country database")
        if (changed and anon_needs_apply(cfg, changed)) or held_needs_apply(cfg, held_changed):
            why.append("network lists")
        why += [w for w in pending if w not in why]
        with config.lock():  # load + apply under the lock: never re-apply settings that the panel just replaced
            cfg = config.load()
            if why:
                r = engine.apply(cfg, sites)
                msg = "Config re-applied once for the new {}: {}".format(" and ".join(why), r.get("msg"))
                if not r.get("status"):
                    raise RuntimeError(r.get("msg"))
            else:
                msg = "No re-apply needed (nothing in use changed)"
        _set_pending([])
    except LockTimeout:
        msg = "Re-apply skipped: another change is being applied - retried by the next daily run"
        _set_pending(why)
    except Exception as e:  # a failed apply: the previous configuration stays; retried by the next daily run
        msg = f"Re-apply failed ({e}) - retried by the next daily run"
        _set_pending(why)
    log(msg)
    log("Done")
    _note(paths.GEO_LOG, msg + " (see the network lists log)" if geo_changed else msg)
    return why


def update_check_enabled() -> bool:
    """The `update_check` setting (default on); False when the settings file exists but cannot be read - a damaged
    file must not turn a switched-off check back on."""
    try:
        with open(paths.CONFIG_FILE, encoding="utf-8") as f:
            cfg = json.load(f)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    if not isinstance(cfg, dict):
        return False
    return to_bool(cfg.get("update_check", True))


def start_update_check() -> None:
    """Start the update notice in its own detached process (lib/update_check.py): its random delay and request do not
    keep lib/lists.py running, so the panel does not show the lists as updating meanwhile."""
    try:
        panel.start_script("update_check.py")
    except Exception as e:  # noqa: BLE001 - optional
        log(f"update check not started ({type(e).__name__})")


def update_check() -> None:
    """The daily update notice (updatecheck), run by lib/update_check.py: it never re-applies rules or reloads Apache,
    and its result never counts as a failed list update."""
    try:
        new = updatecheck.run(update_check_enabled())
    except Exception as e:  # noqa: BLE001 - optional
        log(f"update check skipped ({type(e).__name__})")
        return
    if new is not None:
        if new["ok"]:
            log("update check: latest release {}".format(new["latest"] or "-"))
        else:
            log("update check: could not check: {}".format(new["error"]))


def main(argv: list) -> int:
    if len(argv) > 1 and argv[1] == "update":
        update()
        start_update_check()
        return 0
    if len(argv) > 1 and argv[1] == "update-check":
        update_check()
        return 0
    print(__doc__)
    return 0
