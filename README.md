# OpenWAF for aaPanel

**A free web application firewall plugin for [aaPanel](https://www.aapanel.com/) (Apache)**, built on
[ModSecurity 2](https://github.com/owasp-modsecurity/ModSecurity) and the [OWASP Core Rule Set](https://coreruleset.org/).
Install it from a zip, manage everything from the panel: per-site protection, attack logs with full request details,
one-click false-positive fixes, IP and country lists, and AWS-style rate limiting.

[![CI](https://github.com/zeeemughal/openwaf-aapanel/actions/workflows/ci.yml/badge.svg)](https://github.com/zeeemughal/openwaf-aapanel/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

> **Status: beta.** Works on aaPanel 8 with Apache 2.4 (see [tested platforms](#tested-platforms)). **Nginx is not
> supported yet.** Start in **Monitor mode** and review the logs before switching a site to Protection.

![Dashboard](docs/screenshots/overview.png)

## Features

- **One-click engine install** – compiles ModSecurity 2 for aaPanel's own Apache and installs OWASP CRS 4. Your sites
  are not affected until you switch the WAF on.
- **Per-site control** – Protection (block), Monitor (log only) or Off for each site, with its own paranoia level and
  anomaly threshold. *Monitor for 7 days* switches to Protection by itself.
- **Dashboard** – blocked vs. let-through attacks over time, attack types, top IPs / rules / URLs / countries, filter by
  site and date.
- **Attack logs** – every event with the full request (headers, body), every matched rule and the exact field that
  triggered it; search, filter, CSV export.
- **False-positive fixes in one click** – from any event: turn off a rule (or a whole tag) for one field, one URL, one
  site or everywhere.
- **IP allow / block lists** (IPv4/IPv6, CIDR) and **URL allowlist**.
- **Access rules** – IP rules for one site or path: *only these IPs* (e.g. lock `/wp-admin` or `/api/` to the office),
  *block these IPs*, or *trust these IPs*.
- **Country access** – block selected countries or allow only selected countries (DB-IP Lite, updated monthly), globally
  and per site with inheritance: a site can follow the global rule, add/remove countries, have its own rule, or none.
- **Rate limiting** that works like AWS WAF rate-based rules: per client IP, blocked only while over the limit, optional
  ban for brute-force targets, scope by site / path / method, *Count* mode for safe tuning, `Retry-After` header.
- **Custom ModSecurity rules** with a syntax check before anything is applied.
- **Safe by design** – every change is tested with `httpd -t` and rolled back if Apache would not accept it; a watchdog
  repairs the WAF after Apache is reinstalled or upgraded from the App Store.

| Attack logs | Event details |
|---|---|
| ![Logs](docs/screenshots/logs.png) | ![Details](docs/screenshots/detail.png) |

| Rate limiting | Rules & exclusions |
|---|---|
| ![Rate limiting](docs/screenshots/rate-limiting.png) | ![Rules](docs/screenshots/rules.png) |

## Requirements

- aaPanel 8.x (tested with 8.0.8)
- **Apache 2.4** installed from the aaPanel App Store (Nginx is not supported yet)
- Debian 12, Ubuntu 24.04 or AlmaLinux 9 (see [tested platforms](#tested-platforms)).
  On AlmaLinux/Rocky 9 aaPanel compiles Apache from source and needs the **CRB** repository:
  `dnf config-manager --set-enabled crb` before installing Apache from the App Store.
- Internet access during installation (ModSecurity, CRS and the country database are downloaded) and ~300 MB free disk
- Build tools are installed automatically (`build-essential`/`gcc`, libxml2, yajl, curl and pcre2 development packages)

## Install

1. Download `modsec_waf-<version>.zip` from the [Releases](https://github.com/zeeemughal/openwaf-aapanel/releases) page,
   or build it yourself with `tools/package.sh` (creates `dist/modsec_waf-<version>.zip`).
2. In aaPanel open **App Store → Third-party apps → Import plugin** and select the zip.
3. Open **OpenWAF**. The engine build starts automatically and takes 1–3 minutes.
4. Turn the WAF on. It starts in **Monitor mode**: attacks are logged as *Let through* but nothing is blocked.
5. Use your sites normally for a while and check **Attack Logs**. For each false positive, open the event and click
   *create exclusion*.
6. Switch sites (or everything) to **Protection** mode.

**Upgrade:** import the newer zip the same way. Settings and logs are kept.

**Uninstall:** App Store → OpenWAF → Uninstall. The plugin detaches itself from Apache first, then removes the module,
its data and its cron jobs.

## How it works

```
Browser ─▶ Apache ─▶ ModSecurity 2 ─┬─ OpenWAF rules (IP lists, country, URL allowlist, rate limits, site modes)
                                    ├─ OWASP CRS 4 (anomaly scoring, paranoia levels 1-4)
                                    └─ JSON audit log ─▶ collector (cron, 1 min) ─▶ SQLite ─▶ dashboard / logs
```

- The plugin's Apache include is `/www/server/panel/vhost/apache/0.modsec_waf.conf`. It loads the module only when the
  module file exists (`<IfFile>`), so a missing module can never stop Apache.
- All generated configuration lives in `/www/server/modsec_waf/conf` and is rebuilt from the settings on every change.
- A watchdog (cron, every minute) notices when Apache is reinstalled or upgraded, keeps Apache running, rebuilds the
  module and re-attaches the WAF. The panel shows a *Protection is OFF* banner while this happens.
- Result labels in the logs:

  | Label | Meaning |
  |---|---|
  | **Blocked** | Stopped by the WAF |
  | **Blocked by server** | Over the WAF threshold, but Apache rejected it itself first (e.g. aaPanel denies `.env`/`.git`) |
  | **Let through** | An attack that reached the site because the site is in Monitor mode |
  | **Counted** | A rate-limit rule in Count mode (logged only, by design) |
  | **Low score** | Matched rules but stayed under the blocking threshold (stored only if enabled) |

## Modes, paranoia and new sites

| Mode | What happens to an attack |
|---|---|
| **Protection** | Blocked (HTTP 403) and logged |
| **Monitor** | Logged as *Let through*, but reaches the site — use it on a new site to find false alarms first |
| **Off** | The WAF ignores the site completely (no inspection, no logs, IP and country lists do not apply) |
| **Default** | Follows the global mode (Rules & Exclusions) |

**Paranoia level** sets how strict the OWASP rules are: **1** (recommended, very few false alarms), **2** (more rules,
some tuning), **3** (strict, expect false alarms), **4** (paranoid, needs a lot of tuning). Higher levels *add* rules, so
raise it one step at a time and watch the logs.

**New sites are protected immediately** with the default mode and paranoia level — the WAF runs for the whole Apache
server, not per vhost. Mode and paranoia can be overridden per site; rate rules and exclusions can be limited to one
site; IP lists, country rules, the URL allowlist and the rule categories apply to all sites. Domains added to a site in
aaPanel are picked up automatically within a minute.

## Access rules

IP rules for a site and/or path (prefix, exact or regex):

| Action | Effect |
|---|---|
| **Only these IPs** | Everyone else gets 403 — e.g. only the office may open `/wp-admin` |
| **Block these IPs** | These IPs get 403 on that site / path |
| **Trust these IPs** | These IPs skip the WAF on that site / path |

Access rules run right after the global allow list (IPs there are always trusted) and **before** the URL allowlist and
sites switched Off, so a lock on a path cannot be undone by those. Order among access rules: Block, then Only these
IPs, then Trust. "Only these IPs" for every site and path at once is refused (it would lock everybody out).

## Country rules per site

The **global rule** applies to every site. On the *Per-site rules* tab each site can use:

| Setting | Effect | Example (global: block CN, RU) |
|---|---|---|
| **Default** | Exactly the global rule | blocks CN, RU |
| **Default + changes** | Global rule plus "also block" and minus "do not block" | also block IR, KP → blocks CN, IR, KP, RU; do not block CN → blocks RU |
| **Own rule** | Its own block or allow-only list; ignores the global rule | allow only GB, PK |
| **No country rule** | No country check for this site (the rest of the WAF still applies) | – |

Changes to the global list reach *Default* and *Default + changes* sites automatically. If the global rule is switched
between *block* and *allow only*, a site's changes would change meaning, so they are ignored (the site follows the global
rule) and flagged until you review them. Sites that end up with the same list share one copy in memory.

## Rate limiting

Rules count requests per client IP in a fixed window (10 s – 10 min). A client over the limit is blocked until the
window ends and is then allowed again automatically — the same behaviour as AWS WAF rate-based rules. Add a **ban**
only for brute-force targets such as login pages. Use **Count** to try a rule without blocking anybody.

Counting is approximate: under heavy parallel load a few percent over the limit can get through (ModSecurity 2's shared
counters). Visitors behind one shared IP (offices, mobile carriers) count as one client.

## Limitations

- **Nginx is not supported yet.**
- **Behind Cloudflare or another proxy/CDN** the WAF sees the proxy's IP, so IP lists, country rules and rate limits act
  on the proxy, not the visitor. Do not use those features behind a CDN yet; real-client-IP support is planned.
- Request bodies of blocked requests are stored in the log database, which can include form data such as passwords.
  Masking of sensitive fields is planned. Restrict access to the panel accordingly.
- ModSecurity, the rule set and the country database are downloaded at install time without signature verification
  (planned).

## Tested platforms

| OS | aaPanel | Apache | Result |
|---|---|---|---|
| Ubuntu 24.04 | 8.0.8 | 2.4.71 (App Store, prebuilt) | ✅ incl. upgrade from 1.1 and automatic recovery after an Apache reinstall |
| Debian 12 | 8.0.8 | 2.4.71 (App Store, prebuilt) | ✅ install, build, blocking, rate limiting, uninstall |
| AlmaLinux 9 | 8.0.8 | 2.4.71 (App Store, compiled from source) | ✅ install (build enables CRB for yajl itself), blocking, rate limiting, uninstall |

CI additionally runs every change on a real Apache + ModSecurity (Ubuntu 24.04 packages) + OWASP CRS with live attacks.

## Development

```
modsec_waf/                 the plugin (what goes into the zip)
  modsec_waf_main.py        panel-facing methods (/plugin?action=a&name=modsec_waf&s=<method>)
  openwaf/                  config, generator (pure), engine, collector, stats, watchdog, geo
  lib/                      build script and cron entry points
  index.html, static/js/    the UI (jQuery + layer from aaPanel)
tests/                      pytest; fixtures are real audit-log events with documentation IPs
tools/package.sh            build the importable zip
tools/ci/e2e.sh             end-to-end test on real Apache + ModSecurity (used by CI)
tools/deploy-dev.sh         copy the plugin to a test panel (DEV_HOST=root@host)
tools/ui-harness/           render the UI against a test panel's API without logging in
```

```
python3 -m pip install pytest && python3 -m pytest -q tests
```

Contributions are welcome — please open an issue first for larger changes, and run the tests before sending a pull
request. Security issues: see [SECURITY.md](SECURITY.md).

## License and credits

OpenWAF for aaPanel is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

It builds on [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) and the
[OWASP Core Rule Set](https://github.com/coreruleset/coreruleset) (both Apache-2.0), and uses
[IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0). It is an independent project, not affiliated with aaPanel,
OWASP, Trustwave or DB-IP.
