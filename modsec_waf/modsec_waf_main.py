#!/usr/bin/python
# SPDX-License-Identifier: Apache-2.0
# +-------------------------------------------------------------------
# | OpenWAF for aaPanel - web application firewall (ModSecurity 2 + OWASP CRS)
# | https://github.com/zeeemughal/openwaf-aapanel
# +-------------------------------------------------------------------
# This file only holds the methods the panel UI calls (/plugin?action=a&name=modsec_waf&s=<method>).
# The logic lives in the `openwaf` package next to this file.
#
# Rules for maintainers:
#  * Never define a `_check` method in this class: it would make every method reachable WITHOUT a panel login.
#  * POST parameter names `action`, `s`, `name`, `a` are reserved by the panel.
#  * Everything Apache's `www` user must read/write lives under /www/server/modsec_waf, because the panel
#    chmods the plugin directory to 600 on import.
import functools
import logging
import os
import re
import sqlite3
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
LOG = logging.getLogger("openwaf.panel_api")
sys.path.insert(0, _HERE)

# Bound by _bind() below: the openwaf package is (re)imported when its files change on disk. Declared here so the
# names are known to readers and linters; None until the first _bind().
VERSION = CATEGORIES = None
anon = collector = config = countries = engine = exempt = geo = panel = paths = preview = rules = stats = tuning = None
watchdog = ratestate = selfupdate = updatecheck = V = util = None
arg = err = norm_ip = ok = to_bool = to_int = None


def _bind():
    """(Re)import the openwaf package, reloading it when any of its files changed on disk.

    The panel keeps imported modules in memory between requests and re-reads this main file only when the main file
    itself changes, so a plugin upgrade that only touches the package would otherwise keep running old code.
    Called at import time and at the start of every request (a few stat() calls)."""
    pkg = os.path.join(_HERE, "openwaf")
    try:
        stamp = max(os.path.getmtime(os.path.join(pkg, f)) for f in os.listdir(pkg) if f.endswith(".py"))
    except (OSError, ValueError):
        stamp = None
    cached = sys.modules.get("openwaf")
    fresh = cached is not None and getattr(cached, "_loaded_stamp", None) == stamp
    if fresh and globals().get("config") is not None:
        return  # bound and up to date
    if not fresh:  # changed on disk (or never loaded by us): drop the old modules and import again
        for name in [n for n in sys.modules if n == "openwaf" or n.startswith("openwaf.")]:
            del sys.modules[name]
    import openwaf
    from openwaf import anon, collector, config, countries, engine, exempt, geo, panel, paths, preview, rules, stats
    from openwaf import ratestate, selfupdate, tuning, updatecheck, watchdog
    from openwaf import validate
    from openwaf import util

    openwaf._loaded_stamp = stamp
    globals().update(
        VERSION=openwaf.VERSION,
        collector=collector,
        config=config,
        engine=engine,
        geo=geo,
        panel=panel,
        paths=paths,
        rules=rules,
        stats=stats,
        watchdog=watchdog,
        ratestate=ratestate,
        updatecheck=updatecheck,
        selfupdate=selfupdate,
        countries=countries,
        anon=anon,
        preview=preview,
        tuning=tuning,
        exempt=exempt,
        V=validate,
        CATEGORIES=config.CATEGORIES,
        arg=util.arg,
        err=util.err,
        norm_ip=util.norm_ip,
        ok=util.ok,
        to_bool=util.to_bool,
        to_int=util.to_int,
        util=util,
    )


_bind()


def _locked(method):
    """Run a settings-changing panel method under config.lock(): its config.load() ... config.save() ... apply()
    cannot interleave with the watchdog, the geo/anon updates or another panel request."""

    @functools.wraps(method)
    def wrapper(self, args):
        try:
            with config.lock():
                return method(self, args)
        except util.LockTimeout:
            return err("Another change is being applied right now - try again in a moment")

    return wrapper


class modsec_waf_main:
    def __init__(self):
        _bind()
        for d in (paths.DATA_DIR, paths.CONF_DIR, paths.STATE_DIR, paths.DATA_DIR + "/db", paths.GEO_DIR):
            os.makedirs(d, exist_ok=True)
        try:
            util.secure_root_dir(paths.LOG_DIR)  # also migrates installs from before 1.6 (directory owned by www)
        except OSError as e:  # never block the whole plugin UI on this; apply() refuses until it is fixed
            LOG.error("log directory %s: %s", paths.LOG_DIR, e)
        util.setup_logging(paths.LOG_DIR)

    # ------------------------------------------------------------------ helpers
    def _sites(self):
        return panel.sites()

    def _save_apply(self, cfg, msg):
        """Save + apply; on failure the previous settings are saved and applied again. Callers hold config.lock()."""
        old = config.load()
        config.save(cfg)
        r = engine.apply(cfg)
        if not r["status"]:
            config.save(old)
            engine.apply(old)
            return r
        panel.write_log(msg)
        return ok(msg + (" (Apache reloaded)" if r.get("reloaded") else ""))

    def _acme_note(self, r, cfg):
        """Append the Let's Encrypt warning (exempt.acme_warning) to a successful save message."""
        warn = exempt.acme_warning(cfg, self._sites()) if r.get("status") else None
        if warn:
            r["msg"] += ". Warning: " + warn
        return r

    def _collect(self):
        try:
            collector.run(quiet=True, block=False)
        except (OSError, sqlite3.Error) as e:  # the page still shows what is already stored
            LOG.warning("collector run failed: %s", e)

    # ------------------------------------------------------------------ status / engine
    def get_status(self, args):
        cfg = config.load()
        build = util.read_json(paths.STATE_DIR + "/build.json")
        r = {
            "version": VERSION,
            "webserver": panel.webserver(),
            "apache_installed": engine.apache_installed(),
            "module_installed": engine.module_installed(),
            "module_loaded": engine.module_loaded(),
            "modsec_version": engine.read_state("modsec_version"),
            "crs_installed": engine.crs_installed(),
            "crs_version": engine.read_state("crs_version"),
            "geo_version": engine.read_state("geo_version"),
            "geo_name": geo.SOURCES.get(geo.installed()[0], {}).get("name", ""),
            "geo_ready": os.path.isdir(paths.GEO_DIR + "/cc"),
            "geo_source": cfg.get("geo_source", "user"),
            "geo_built_source": geo.installed()[0],
            "geo_sources": geo.SOURCES,
            "geo_error": geo.last_error(),
            "geo_held": geo.held(),  # a held update (reason, sha256) - the admin may accept it
            "geo_baseline": geo.baseline(),  # the last source switch: a new baseline (not compared with anything)
            "geo_running": panel.script_running("geo.py") or panel.script_running("lists.py"),
            "building": engine.build_running(),
            "build": build,
            "enabled": bool(cfg.get("enabled")) and os.path.exists(paths.INCLUDE_FILE),
            "enabled_setting": bool(cfg.get("enabled")),
            "mode": cfg.get("mode"),
            "paranoia": cfg.get("paranoia"),
            "include_present": os.path.exists(paths.INCLUDE_FILE),
            "db_size": collector.db_size(),
            "log_max_mb": cfg.get("log_max_mb"),
            "acme_warning": exempt.acme_warning(cfg, self._sites()),
            "exempt_paths_dropped": cfg.get("exempt_paths_dropped") or [],
            # Monitor mode without an end date (global and / or site names): the Overview warns
            "monitor_open": config.open_monitors(cfg, self._sites()) if cfg.get("enabled") else [],
            "global_monitor_until": cfg.get("monitor_until", 0),
        }
        r.update(watchdog.status())
        r["update"] = updatecheck.status(to_bool(cfg.get("update_check", True)), VERSION)
        r["update_install"] = selfupdate.last_result()  # the last "Install update" (running / done / failed)
        return r

    def dismiss_update(self, args):
        """Hide the update notice for this version (a newer release shows it again)."""
        try:
            updatecheck.dismiss(arg(args, "version", "") or "")
        except (ValueError, OSError) as e:
            return err(f"Not dismissed: {e}")
        return ok("Dismissed")

    def check_update(self, args):
        """The "Check now" button: ask GitHub at once (at most once a minute); no request while the update notice is off."""
        cfg = config.load()
        enabled = to_bool(cfg.get("update_check", True))
        r = updatecheck.check_now(enabled)
        status = updatecheck.status(enabled, VERSION)
        if r["checked"] and status.get("update_available"):
            r["msg"] = f"OpenWAF {status['latest']} is available (you run {VERSION})"
        elif r["checked"] and status.get("ok"):
            r["msg"] = f"You run the latest release ({VERSION})"
        out = ok(r["msg"]) if r["checked"] and status.get("ok") else err(r["msg"])
        out["update"] = status
        return out

    def install_update(self, args):
        """The "Install update" button: start lib/self_update.py for the newer release the update check found (`version` must be
        that release). The admin confirmed it in the UI; the daily check never installs anything."""
        cfg = config.load()
        u = updatecheck.status(to_bool(cfg.get("update_check", True)), VERSION)
        version = arg(args, "version", "") or ""
        if not u.get("update_available") or u.get("latest") != version:
            return err('No newer release is known - turn the update notice on and click "Check now" first')
        if engine.build_running():
            return err("An engine build is running - try again when it is done")
        if selfupdate.running():
            return err("An update is already running")
        # not emptied here: a second start must not wipe a running update's log (the update empties it once it runs)
        panel.start_script(selfupdate.SCRIPT, [version], log=selfupdate.log_file(), truncate=False)
        panel.write_log(f"Started the plugin update from {VERSION} to {version}")
        return ok(f"Update to {version} started. It takes a few minutes; progress is shown below.")

    def get_update_install(self, args):
        f = selfupdate.log_file()
        return {
            "running": selfupdate.running(),
            "log": panel.tail(f, 200) if os.path.exists(f) else "",
            "result": selfupdate.last_result(),
        }

    def install_engine(self, args):
        """Build mod_security2.so and/or download CRS in the background."""
        if not engine.apache_installed():
            return err(
                "Apache is not installed. Install Apache 2.4 from the App Store first (this version supports Apache only)."
            )
        if engine.build_running():
            return err("A build is already running")
        if selfupdate.running():
            return err("A plugin update is running - try again when it is done")
        what = arg(args, "what", "all")
        if what not in ("all", "module", "crs"):
            what = "all"
        panel.start_script("build_modsec.sh", [what], log=paths.BUILD_LOG)
        panel.write_log(f"Started engine build/update ({what})")
        return ok("Started. This takes a few minutes; progress is shown below.")

    def get_build_log(self, args):
        f = paths.BUILD_LOG
        return {
            "running": engine.build_running(),
            "log": panel.tail(f, 200) if os.path.exists(f) else "",
            "status": self.get_status(None),
        }

    @_locked
    def apply_now(self, args):
        r = engine.apply(config.load())
        return ok("Configuration regenerated and Apache reloaded") if r["status"] else r

    def config_test(self, args):
        ok_, out = engine.configtest()
        return {"status": ok_, "msg": out}

    # ------------------------------------------------------------------ sites
    def get_sites(self, args):
        cfg = config.load()
        try:
            counts = stats.site_counts_24h()
        except sqlite3.Error as e:
            LOG.warning("site counts unavailable: %s", e)
            counts = {}
        out = []
        for name, s in self._sites().items():
            sc = cfg["sites"].get(name, {})
            c = {}
            for d in s["domains"]:
                for k, v in counts.get(d, {}).items():
                    c[k] = c.get(k, 0) + v
            out.append(
                {
                    "id": s["id"],
                    "name": name,
                    "domains": s["domains"],
                    "mode": sc.get("mode", "inherit"),
                    "paranoia": sc.get("paranoia", 0),
                    "inbound_threshold": sc.get("inbound_threshold", 0),
                    "monitor_until": sc.get("monitor_until", 0),
                    "blocked_24h": c.get("blocked", 0) + c.get("server", 0),
                    "monitored_24h": c.get("monitored", 0),
                }
            )
        return {
            "sites": out,
            "global_mode": cfg["mode"],
            "global_paranoia": cfg["paranoia"],
            "enabled": cfg["enabled"],
            "global_threshold": cfg["inbound_threshold"],
            "global_monitor_until": cfg.get("monitor_until", 0),
            "monitor_days": [d for d in config.MONITOR_DAYS if d],
            "now": int(time.time()),
        }

    def _monitor_until(self, args, mode, current=0):
        """monitor_days: 0 = until changed, N = switch to Protection after N days, 'keep' = keep the current deadline."""
        if mode != "detect":
            return 0
        days = arg(args, "monitor_days", "keep")
        if days == "keep":
            return int(current or 0)
        days = to_int(days, 0)
        if days not in config.MONITOR_DAYS:
            return None
        return int(time.time()) + days * 86400 if days else 0

    @_locked
    def set_site(self, args):
        site = arg(args, "site_name", "")
        if site not in self._sites():
            return err("Unknown site")
        mode = arg(args, "mode", "inherit")
        if mode not in ("inherit", "block", "detect", "off"):
            return err("Invalid mode")
        cfg = config.load()
        old = cfg["sites"].get(site) or {}
        until = self._monitor_until(args, mode, old.get("monitor_until") if old.get("mode") == "detect" else 0)
        if until is None:
            return err("Invalid monitor period")
        thr = to_int(arg(args, "inbound_threshold", old.get("inbound_threshold", 0)), 0, 0, 1000)
        entry = {"mode": mode, "paranoia": to_int(arg(args, "paranoia", 0), 0, 0, 4)}
        if thr:
            entry["inbound_threshold"] = thr
        if until:
            entry["monitor_until"] = until
        cfg["sites"][site] = entry
        msg = f"Site {site} set to {mode}"
        if until:
            msg += ", Protection from " + time.strftime("%Y-%m-%d %H:%M", time.localtime(until))
        return self._save_apply(cfg, msg)

    # ------------------------------------------------------------------ global settings
    def get_config(self, args):
        cfg = config.load()
        cfg["limits"] = {k: list(v) for k, v in config.LIMITS.items()}
        cfg["monitor_days"] = [d for d in config.MONITOR_DAYS if d]
        cfg["category_info"] = [{"key": c[0], "title": c[1], "desc": c[2]} for c in CATEGORIES]
        custom = paths.CONF_DIR + "/custom.conf"
        cfg["custom_rules"] = util.read_text(custom, "")
        return cfg

    @_locked
    def set_global(self, args):
        cfg = config.load()
        mode = arg(args, "mode", cfg["mode"])
        if mode not in ("detect", "block"):
            return err("Invalid mode")
        until = self._monitor_until(args, mode, cfg.get("monitor_until") if cfg["mode"] == "detect" else 0)
        if until is None:
            return err("Invalid monitor period")
        cfg["mode"], cfg["monitor_until"] = mode, until
        for key in (
            "paranoia",
            "inbound_threshold",
            "outbound_threshold",
            "body_limit_mb",
            "body_nofiles_limit_mb",
            "deny_status",
        ):
            cfg[key] = config.clamp(key, arg(args, key, cfg.get(key)))
        for key in ("response_inspection", "log_lowscore", "log_summarize", "auto_rebuild", "block_direct_ip", "update_check"):
            if arg(args, key) is not None:
                cfg[key] = to_bool(arg(args, key))
        for key in ("log_days", "log_max_mb"):
            if arg(args, key) is not None:
                cfg[key] = config.clamp(key, arg(args, key))
        if arg(args, "categories") is not None:
            try:
                import json

                cats = json.loads(arg(args, "categories"))
                for c in CATEGORIES:
                    if c[0] in cats:
                        cfg["categories"][c[0]] = bool(cats[c[0]])
            except (ValueError, TypeError, AttributeError):
                return err("Invalid categories")
        return self._acme_note(self._save_apply(cfg, "Global settings saved"), cfg)

    @_locked
    def set_network_exempt_paths(self, args):
        """Paths that skip the country, Tor / VPN / datacenter and direct-IP rules (one path per line)."""
        cfg = config.load()
        lst, e = exempt.check(arg(args, "exempt_list", "") or "")
        if e:
            return err(e)
        cfg["network_exempt_paths"] = lst
        cfg.pop("exempt_paths_dropped", None)
        return self._acme_note(self._save_apply(cfg, "Exempt paths saved"), cfg)

    @_locked
    def set_enabled(self, args):
        cfg = config.load()
        want = to_bool(arg(args, "enabled", "0"))
        if want and not (engine.module_installed() and engine.crs_installed()):
            return err("The engine is not installed yet. Run the installation first.")
        cfg["enabled"] = want
        return self._save_apply(cfg, "WAF {}".format("enabled" if want else "disabled"))

    # ------------------------------------------------------------------ IP lists
    def get_ip_list(self, args):
        cfg = config.load()
        return {"allow": cfg["ip_allow"], "block": cfg["ip_block"]}

    @_locked
    def add_ip(self, args):
        lst = arg(args, "list_type", "block")
        if lst not in ("allow", "block"):
            return err("Invalid list")
        note = (arg(args, "note", "") or "")[:200]
        good, bad = [], []
        for r in re.split(r"[\s,;]+", arg(args, "ips", "") or ""):
            if r:
                n = norm_ip(r)
                (good if n else bad).append(n or r)
        if not good:
            return err("No valid IP addresses or CIDR ranges")
        cfg = config.load()
        key, other = "ip_" + lst, "ip_" + ("block" if lst == "allow" else "allow")
        existing = set(x["ip"] for x in cfg[key])
        added = 0
        for ip in good:
            cfg[other] = [x for x in cfg[other] if x["ip"] != ip]
            if ip not in existing:
                cfg[key].append({"ip": ip, "note": note, "time": int(time.time())})
                existing.add(ip)
                added += 1
        r = self._save_apply(cfg, f"{added} IP(s) added to the {lst} list")
        if bad and r.get("status"):
            r["msg"] += " (ignored invalid: {})".format(", ".join(bad[:10]))
        return r

    @_locked
    def del_ip(self, args):
        lst = arg(args, "list_type", "block")
        if lst not in ("allow", "block"):
            return err("Invalid list")
        ips = set(re.split(r"[\s,]+", arg(args, "ips", "") or ""))
        cfg = config.load()
        key = "ip_" + lst
        before = len(cfg[key])
        cfg[key] = [x for x in cfg[key] if x["ip"] not in ips]
        return self._save_apply(cfg, f"{before - len(cfg[key])} removed")

    # ------------------------------------------------------------------ country
    def get_country(self, args):
        cfg = config.load()
        codes = countries.country_list(paths.COUNTRY_CODES_JSON, paths.GEO_DIR + "/cc")
        ready = os.path.isdir(paths.GEO_DIR + "/cc")
        names = {c["code"]: c["name"] for c in codes}
        sites, per_site = self._sites(), []
        for name in sorted(sites):
            e = countries.effective(cfg, name)
            s = (cfg.get("country_sites") or {}).get(name) or {}
            per_site.append(
                {
                    "name": name,
                    "domains": sites[name]["domains"],
                    "setting": s.get("setting", "default"),
                    "add": s.get("add", []),
                    "remove": s.get("remove", []),
                    "own_mode": s.get("own_mode", "block"),
                    "own_list": s.get("own_list", []),
                    "effective": e,
                    "summary": countries.describe(e, names),
                }
            )
        total = countries.ranges_loaded(paths.CONF_DIR)
        built_source, built_version = geo.installed()
        return {
            "config": cfg["country"],
            "exempt_paths": cfg.get("network_exempt_paths") or [],
            "countries": codes,
            "geo_version": built_version,
            "geo_ready": ready,
            "geo_built_source": built_source,
            "geo_name": geo.SOURCES.get(built_source, {}).get("name", ""),
            "geo_running": panel.script_running("geo.py"),
            "sites": per_site,
            "change_base": countries.change_base(cfg),
            "ranges_loaded": total,
        }

    def _country_codes(self, raw):
        return sorted(set(c.strip().upper() for c in re.split(r"[\s,]+", raw or "") if V.COUNTRY_RE.match(c.strip().upper())))

    @_locked
    def set_country(self, args):
        cfg = config.load()
        mode = arg(args, "mode", "off")
        if mode not in ("off", "block", "allow"):
            return err("Invalid mode")
        codes = self._country_codes(arg(args, "codes", ""))
        if mode != "off" and not codes:
            return err("Select at least one country")
        if mode != "off" and not os.path.isdir(paths.GEO_DIR + "/cc"):
            return err("The country database is not downloaded yet. Click 'Update database' first.")
        # exempt paths are a shared setting since 1.6.1 (set_network_exempt_paths); an old cached UI may still send
        # "exempt_paths" here: it is ignored
        cfg["country"] = {"mode": mode, "list": codes}
        r = self._acme_note(self._save_apply(cfg, "Country rules saved"), cfg)
        stale = [n for n in sorted(self._sites()) if countries.effective(cfg, n)["stale"]]
        if r.get("status") and stale:
            r["msg"] += (
                ". Note: the per-site changes of {} were made for the other global mode and are ignored "
                "until you review them.".format(", ".join(stale))
            )
        return r

    @_locked
    def set_country_site(self, args):
        site = arg(args, "site_name", "")
        if site not in self._sites():
            return err("Unknown site")
        setting = arg(args, "setting", "default")
        if setting not in countries.SETTINGS:
            return err("Invalid setting")
        cfg = config.load()
        entry = {"setting": setting}
        if setting == "changes":
            add, remove = self._country_codes(arg(args, "add", "")), self._country_codes(arg(args, "remove", ""))
            if not add and not remove:
                return err("Choose at least one country to add or remove, or pick 'Default'")
            entry.update(base_mode=countries.change_base(cfg), add=add, remove=remove)
        elif setting == "own":
            own_mode, own = arg(args, "own_mode", "block"), self._country_codes(arg(args, "own_list", ""))
            if own_mode not in ("block", "allow"):
                return err("Invalid mode")
            if not own:
                return err("Select at least one country for the site's own rule")
            entry.update(own_mode=own_mode, own_list=own)
        cs = dict(cfg.get("country_sites") or {})
        if setting == "default":
            cs.pop(site, None)
        else:
            cs[site] = entry
        cfg["country_sites"] = cs
        if countries.effective(cfg, site)["mode"] != "off" and not os.path.isdir(paths.GEO_DIR + "/cc"):
            return err("The country database is not downloaded yet. Click 'Update database' first.")
        return self._acme_note(
            self._save_apply(cfg, f"Country rule for {site}: {countries.describe(countries.effective(cfg, site))}"), cfg
        )

    def _start_geo_update(self, force=False):
        panel.start_script("geo.py", ["update", "--force"] if force else ["update"], log=paths.GEO_LOG)

    def update_geo(self, args):
        if panel.script_running("geo.py") or panel.script_running("lists.py"):
            return err("The country database update is already running")
        self._start_geo_update(force=True)
        name = geo.SOURCES.get(config.load().get("geo_source", "dbip"), {}).get("name", "country database")
        return ok(f"Downloading {name} in the background (1-2 minutes)")

    @_locked
    def set_geo_source(self, args):
        source = arg(args, "geo_source", "")
        if source not in geo.SOURCES:
            return err("Unknown country database")
        if panel.script_running("geo.py") or panel.script_running("lists.py"):
            return err("A country database update is running - try again in a minute")
        cfg = config.load()
        cfg["geo_source"] = source
        config.save(cfg)
        if geo.installed()[0] == source:
            return ok("{} is already in use".format(geo.SOURCES[source]["name"]))
        self._start_geo_update(force=True)
        return ok(
            "Switching to {}: downloading in the background (1-2 minutes). Country rules keep using the current "
            "database until the new one is ready.".format(geo.SOURCES[source]["name"])
        )

    def lookup_ip(self, args):
        ip = norm_ip(arg(args, "ip", ""))
        if not ip:
            return err("Invalid IP")
        return {"ip": ip, "country": geo.lookup(ip) or ""}

    # ------------------------------------------------------------------ URL allowlist
    def get_url_allow(self, args):
        return {"list": config.load()["url_allow"], "sites": sorted(self._sites())}

    @_locked
    def add_url_allow(self, args):
        url = (arg(args, "url", "") or "").strip()
        match = arg(args, "match", "prefix")
        site = arg(args, "site_name", "") or ""
        e = V.check_url(url, match, site, self._sites())
        if e:
            return err(e)
        cfg = config.load()
        cfg["url_allow"].append(
            {
                "id": panel.random_id(),
                "url": url,
                "match": match,
                "site": site,
                "note": (arg(args, "note", "") or "")[:200],
                "time": int(time.time()),
            }
        )
        return self._save_apply(cfg, "URL added to the allow list")

    @_locked
    def del_url_allow(self, args):
        uid = arg(args, "item_id", "")
        cfg = config.load()
        cfg["url_allow"] = [x for x in cfg["url_allow"] if x.get("id") != uid]
        return self._save_apply(cfg, "Removed")

    # ------------------------------------------------------------------ rate limiting
    def get_rate_rules(self, args):
        self._collect()
        cfg = config.load()
        try:
            recent = stats.recently_limited(cfg["rate_rules"])
        except sqlite3.Error as e:
            LOG.warning("recently limited clients unavailable: %s", e)
            recent = []
        return {
            "rules": cfg["rate_rules"],
            "notice": cfg.get("rate_notice") or [],
            "store_errors": watchdog.rate_store_errors(),
            "removed_dropped": ratestate.dropped(),
            "max_enabled": rules.MAX_ENABLED_RATE_RULES,
            "recent": recent,
            "sites": sorted(self._sites()),
            "windows": list(V.RATE_WINDOWS),
            "methods": list(V.RATE_METHODS),
            "now": int(time.time()),
        }

    @_locked
    def save_rate_rule(self, args):
        cfg = config.load()
        rid = (arg(args, "rule_id", "") or "").strip()
        name = (arg(args, "rule_name", "") or "").strip()
        site = arg(args, "site_name", "") or ""
        # NB: not called "path" - aaPanel rewrites any parameter named `path` (\ -> /, // -> /) as if it were a file path
        path = (arg(args, "rule_path", "") or "").strip()
        match = arg(args, "match", "prefix") if path else ""
        e = rules.check_rule_name(cfg["rate_rules"], name, rid) or rules.check_scope(site, path, match, self._sites())
        if e:
            return err(e)
        methods = [m for m in re.split(r"[\s,]+", (arg(args, "methods", "") or "").upper()) if m]
        if any(m not in V.RATE_METHODS for m in methods):
            return err("Invalid HTTP method")
        window = to_int(arg(args, "window", 60), 60)
        if window not in V.RATE_WINDOWS:
            return err("Window must be one of " + ", ".join(str(w) for w in V.RATE_WINDOWS) + " seconds")
        action = arg(args, "rule_action", "block")
        if action not in ("block", "count"):
            return err("Invalid action")
        if to_int(arg(args, "limit", 0), 0) < 10:
            return err("The limit must be at least 10 requests")
        rule = {
            "id": rid or panel.random_id(),
            "name": name,
            "enabled": to_bool(arg(args, "enabled", "1")),
            "site": site,
            "path": path,
            "match": match,
            "methods": methods,
            "count_static": to_bool(arg(args, "count_static", "0")),
            "limit": to_int(arg(args, "limit", 600), 600, 10, 10000000),
            "window": window,
            "action": action,
            "penalty": 0 if action == "count" else to_int(arg(args, "penalty", 0), 0, 0, 86400 * 30),
            "status": to_int(arg(args, "status", 429), 429, 400, 599),
        }
        for _ in range(20):  # a new rule: an id whose counter key no other rule has
            if rid or not any(rules.rate_key(r) == rules.rate_key(rule) for r in cfg["rate_rules"]):
                break
            rule["id"] = panel.random_id()
        old = next((r for r in cfg["rate_rules"] if r["id"] == rule["id"]), None)
        if old and old.get("collection"):
            rule["collection"] = old["collection"]  # keep its counters where they are
        e = rules.place_rate_rule(cfg["rate_rules"] + ([] if old else [rule]), rule) or rules.upsert(
            cfg["rate_rules"], rule, rules.MAX_RATE_RULES, "rate rules"
        )
        if e:
            return err(e)
        return self._save_apply(cfg, f"Rate rule '{name}' saved")

    @_locked
    def del_rate_rule(self, args):
        cfg = config.load()
        cfg["rate_rules"] = rules.delete_rule(cfg["rate_rules"], arg(args, "rule_id", ""))
        return self._save_apply(cfg, "Rate rule removed")

    @_locked
    def toggle_rate_rule(self, args):
        cfg = config.load()
        r = rules.toggle_rule(cfg["rate_rules"], arg(args, "rule_id", ""), to_bool(arg(args, "enabled", "0")))
        if not r:
            return err("Rule not found")
        e = rules.place_rate_rule(cfg["rate_rules"], r)
        if e:
            return err(e)
        return self._save_apply(cfg, "Rate rule '{}' {}".format(r["name"], "enabled" if r["enabled"] else "disabled"))

    def clear_cc_bans(self, args):
        engine.clear_rate_counters()
        watchdog.clear_rate_store_errors()
        panel.write_log("Rate limit counters reset")
        return ok("All rate-limit counters and bans reset")

    @_locked
    def clear_rate_notice(self, args):
        cfg = config.load()
        cfg["rate_notice"] = []
        config.save(cfg)
        return ok("Dismissed")

    # ------------------------------------------------------------------ access rules (IP rules per site / path)
    def get_access_rules(self, args):
        cfg = config.load()
        return {"rules": cfg.get("access_rules", []), "sites": sorted(self._sites())}

    @_locked
    def save_access_rule(self, args):
        cfg = config.load()
        cfg["access_rules"] = cfg.get("access_rules") or []
        rid = (arg(args, "rule_id", "") or "").strip()
        name = (arg(args, "rule_name", "") or "").strip()
        action = arg(args, "rule_action", "only")
        site = arg(args, "site_name", "") or ""
        # NB: not called "path" - aaPanel rewrites any parameter named `path` (\ -> /, // -> /)
        path = (arg(args, "rule_path", "") or "").strip()
        match = arg(args, "match", "prefix") if path else ""
        e = rules.check_rule_name(cfg["access_rules"], name, rid)
        if not e and action not in V.ACCESS_ACTIONS:
            e = "Invalid action"
        e = e or rules.check_scope(site, path, match, self._sites())
        if e:
            return err(e)
        ips, bad = V.parse_ips(arg(args, "ips", ""))
        if bad:
            return err("Invalid IP / CIDR: " + ", ".join(bad[:10]))
        if not ips:
            return err("Enter at least one IP address or CIDR range")
        if action == "only" and not site and not path:
            return err(
                "'Only these IPs' for all sites and all paths would lock everyone else out of every site. "
                "Limit it to a site or a path (or use the global allow list for trusted IPs)."
            )
        rule = {
            "id": rid or panel.random_id(),
            "name": name,
            "enabled": to_bool(arg(args, "enabled", "1")),
            "site": site,
            "path": path,
            "match": match,
            "ips": ips,
            "action": action,
            "status": to_int(arg(args, "status", 403), 403, 400, 599),
            "note": (arg(args, "note", "") or "")[:200],
        }
        e = rules.upsert(cfg["access_rules"], rule, rules.MAX_ACCESS_RULES, "access rules")
        if e:
            return err(e)
        return self._save_apply(cfg, f"Access rule '{name}' saved")

    @_locked
    def del_access_rule(self, args):
        cfg = config.load()
        cfg["access_rules"] = rules.delete_rule(cfg.get("access_rules") or [], arg(args, "rule_id", ""))
        return self._save_apply(cfg, "Access rule removed")

    @_locked
    def toggle_access_rule(self, args):
        cfg = config.load()
        r = rules.toggle_rule(cfg.get("access_rules") or [], arg(args, "rule_id", ""), to_bool(arg(args, "enabled", "0")))
        if not r:
            return err("Rule not found")
        return self._save_apply(cfg, "Access rule '{}' {}".format(r["name"], "enabled" if r["enabled"] else "disabled"))

    # ------------------------------------------------------------------ anonymous networks (Tor / VPN / datacenter)
    def get_anon(self, args):
        cfg = config.load()
        cnt, st = anon.counts(), anon.status()
        lists = [
            {
                "key": k,
                "title": s["title"],
                "credit": s["credit"],
                "entries": cnt.get(k, 0),
                "updated": (st.get(k) or {}).get("updated", 0),
                "error": (st.get(k) or {}).get("error", ""),  # the last download failed (the list in use was kept)
                "held": (st.get(k) or {}).get("refused") or None,  # an update held for review (reason, sha256)
            }
            for k, s in anon.SOURCES.items()
        ]
        return {
            "config": cfg["anon"],
            "exempt_paths": cfg.get("network_exempt_paths") or [],
            "lists": lists,
            "sites": sorted(self._sites()),
            "updating": panel.script_running("anon.py") or panel.script_running("lists.py"),
        }

    def _anon_from_args(self, args, a):
        """The cfg["anon"] a set_anon / preview request describes: (dict, error)."""
        cats = {}
        for c in anon.CATEGORIES:
            v = arg(args, "cat_" + c, (a.get("categories") or {}).get(c, "off"))
            if v not in ("off", "monitor", "block"):
                return None, "Invalid action for " + c
            cats[c] = v
        paths_ = [p.strip() for p in (arg(args, "anon_paths", "") or "").splitlines() if p.strip()]
        for p in paths_:
            e = V.check_url(p, "prefix")
            if e:
                return None, f"Invalid path {p}: {e}"
        sites = self._sites()
        exempt_sites = [s for s in re.split(r"[\s,]+", arg(args, "exempt_sites", "") or "") if s]
        if any(s not in sites for s in exempt_sites):
            return None, "Unknown site in the exempt list"
        out = dict(a)
        out.update(
            categories=cats,
            paths=paths_,
            exempt_sites=exempt_sites,
            allow_crawlers=to_bool(arg(args, "allow_crawlers", "1")),
            allow_relay=to_bool(arg(args, "allow_relay", "1")),
            status=to_int(arg(args, "status", a.get("status", 403)), 403, 400, 599),
        )
        return out, None

    @_locked
    def set_anon(self, args):
        cfg = config.load()
        a, e = self._anon_from_args(args, cfg["anon"])
        if e:
            return err(e)
        missing = [c for c, v in a["categories"].items() if v != "off" and not anon.counts().get(c)]
        if missing:
            return err("The lists are not downloaded yet ({}). Click 'Update lists' first.".format(", ".join(missing)))
        cfg["anon"] = a
        return self._acme_note(self._save_apply(cfg, "Anonymous network rules saved"), cfg)

    def accept_list(self, args):
        """Apply a held list update an admin reviewed: `list_name` (geo or a network list), the `sha256` shown to them,
        `beyond_hard_cap` for an update beyond the hard limit. Then the rules are applied again."""
        name = arg(args, "list_name", "")
        sha = (arg(args, "sha256", "") or "").strip()
        beyond = to_bool(arg(args, "beyond_hard_cap", "0"))
        try:
            if name == "geo":
                what = geo.accept(sha)
            elif name in anon.SOURCES:
                what = anon.accept(name, sha, beyond)
            else:
                return err("Unknown list")
        except util.LockTimeout:
            return err("A list update is running - try again when it is done")
        except RuntimeError as e:
            return err(str(e))
        panel.write_log(f"Held list update accepted: {name} (sha256 {sha})")
        try:
            with config.lock():
                r = engine.apply(config.load())
        except util.LockTimeout:
            return ok(f"Accepted ({what}); another change is being applied - the next one uses it")
        return ok(f"Accepted: {what}") if r.get("status") else err(f"Accepted ({what}), but applying failed: {r.get('msg')}")

    def update_anon(self, args):
        if panel.script_running("anon.py") or panel.script_running("lists.py"):
            return err("An update is already running")
        panel.start_script("anon.py", ["update"], log=paths.ANON_LOG)
        return ok("Downloading the lists in the background (about a minute)")

    # ------------------------------------------------------------------ exclusions
    @_locked
    def add_exclusion(self, args):
        rules, e = V.parse_rules(arg(args, "rules", ""))
        if e:
            return err(e)
        target = (arg(args, "target", "") or "").strip()
        e = V.check_target(target)
        if e:
            return err(e)
        sites = self._sites()
        url = (arg(args, "url", "") or "").strip()
        match = arg(args, "match", "prefix")
        site = arg(args, "site_name", "") or ""
        if url:
            e = V.check_url(url, match, site, sites)
            if e:
                return err(e)
        elif site and site not in sites:
            return err("Unknown site")
        cfg = config.load()
        cfg["exclusions"].append(
            {
                "id": panel.random_id(),
                "rules": rules,
                "target": target,
                "url": url,
                "match": match,
                "site": site,
                "note": (arg(args, "note", "") or "")[:200],
                "time": int(time.time()),
            }
        )
        return self._save_apply(cfg, "Exclusion added")

    @_locked
    def del_exclusion(self, args):
        uid = arg(args, "item_id", "")
        cfg = config.load()
        cfg["exclusions"] = [x for x in cfg["exclusions"] if x.get("id") != uid]
        return self._save_apply(cfg, "Exclusion removed")

    # ------------------------------------------------------------------ one-click field exclusion (from a log event)
    def _field_exclusion(self, args):
        rules_ = [r for r in re.split(r"[\s,]+", arg(args, "rule_list", "") or "") if r]
        return tuning.proposal(
            to_int(arg(args, "log_id", 0), 0),
            (arg(args, "target", "") or "").strip(),
            self._sites(),
            with_site=to_bool(arg(args, "with_site", "1")),
            rules=rules_ or None,
        )

    def preview_field_exclusion(self, args):
        """What "exclude this field from these rules on this path" would add, the rule text and its effect."""
        ex, e = self._field_exclusion(args)
        if e:
            return err(e)
        sites = self._sites()
        cfg = collector.load_config()
        cfg_full = config.load()
        return {
            "status": True,
            "exclusion": ex,
            "rule_text": tuning.generated_rule(ex, sites),
            "impact": tuning.impact(ex, sites, dict(cfg, inbound_threshold=cfg_full["inbound_threshold"])),
            "exists": any(tuning.same(ex, x) for x in cfg_full["exclusions"]),
        }

    @_locked
    def add_field_exclusion(self, args):
        ex, e = self._field_exclusion(args)
        if e:
            return err(e)
        cfg = config.load()
        if any(tuning.same(ex, x) for x in cfg["exclusions"]):
            return err("This exclusion exists already")
        eid = to_int(arg(args, "log_id", 0), 0)
        ex.update(id=panel.random_id(), note=f"false positive from event #{eid}", time=int(time.time()))
        cfg["exclusions"].append(ex)
        return self._save_apply(
            cfg, "Exclusion added: {} no longer checked by {} on {}".format(ex["target"], ", ".join(ex["rules"]), ex["url"])
        )

    # ------------------------------------------------------------------ preview before switching to Block
    def preview_block(self, args):
        """What a stricter setting would have blocked in the last days (see openwaf/preview.py).

        kind: crs (OWASP rules Monitor -> Protection; site_name = one site, empty = global), country (mode, codes),
        anon (the VPN & Datacenter form), direct_ip. days: 1-30."""
        try:
            with preview.single_flight():
                return self._preview_block(args)
        except preview.Busy:
            return err("A preview is already running - try again when it has finished")

    def _preview_block(self, args):
        self._collect()
        kind = arg(args, "kind", "crs")
        days = to_int(arg(args, "days", 7), 7, 1, preview.MAX_DAYS)
        cfg = config.load()
        sites = self._sites()
        if kind == "crs":
            site = arg(args, "site_name", "") or ""
            if site and site not in sites:
                return err("Unknown site")
            return dict(preview.preview_crs(cfg, sites, site, days, geo.lookup), status=True)
        if kind == "country":
            mode = arg(args, "mode", "off")
            if mode not in ("off", "block", "allow"):
                return err("Invalid mode")
            proposal = {"mode": mode, "list": self._country_codes(arg(args, "codes", ""))}
        elif kind == "anon":
            proposal, e = self._anon_from_args(args, cfg["anon"])
            if e:
                return err(e)
        elif kind == "direct_ip":
            proposal = {}
        else:
            return err("Unknown preview")
        return dict(preview.preview_lists(kind, cfg, proposal, sites, days, geo.lookup), status=True)

    def get_slow(self, args):
        """Slowest paths and rules by WAF processing time (logged events only)."""
        self._collect()
        return stats.slow(args, self._sites())

    # ------------------------------------------------------------------ custom rules
    @_locked
    def save_custom_rules(self, args):
        body = arg(args, "rules", "") or ""
        e = V.check_custom_rules(body)
        if e:
            return err(e)
        custom = paths.CONF_DIR + "/custom.conf"
        old = util.read_text(custom, "")
        with open(custom, "w") as f:
            f.write(body)
        r = engine.apply(config.load())
        if not r["status"]:
            with open(custom, "w") as f:
                f.write(old)
            engine.apply(config.load())
            return r
        warning = V.custom_rules_warning(body)
        return ok("Custom rules saved and Apache reloaded" + (". " + warning if warning else ""))

    # ------------------------------------------------------------------ logs
    def get_overview(self, args):
        self._collect()
        r = stats.overview(args, config.load(), self._sites())
        r["status"] = self.get_status(None)
        return r

    def get_logs(self, args):
        self._collect()
        return stats.logs(args, self._sites())

    def get_log_detail(self, args):
        d = stats.detail(to_int(arg(args, "log_id", 0), 0))
        return d if d else err("Not found")

    def export_logs(self, args):
        fn = os.path.join(paths.PANEL_TEMP, "openwaf_logs_{}.csv".format(time.strftime("%Y%m%d_%H%M%S")))
        with open(fn, "w") as f:
            f.write(stats.export_csv(args, self._sites()))
        return ok(fn)

    def clear_logs(self, args):
        collector.clear_events()
        panel.write_log("Attack logs cleared")
        return ok("Logs cleared")

    def get_text_log(self, args):
        files = {
            "build": paths.BUILD_LOG,
            "geo": paths.GEO_LOG,
            "anon": paths.ANON_LOG,
            "update": selfupdate.log_file(),
            "apache": engine.apache_error_log(),
        }
        f = files.get(arg(args, "log_name", "build"))
        if not f or not os.path.exists(f):
            return {"log": ""}
        return {"log": panel.tail(f, 300)}
