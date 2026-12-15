# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [1.6.1] - 2026-12-15

### Fixed
- **Let's Encrypt renewals failed with VPN & Datacenter set to Block.** The Tor / VPN / datacenter rules had no path
  exemption, so HTTP-01 validators (which run in cloud datacenters) were denied and certificates stopped renewing.
  The country rules and direct-IP blocking already skipped `/.well-known/`; the network rules now do too.

### Changed
- **One setting for exempt paths:** *Settings → Paths that skip country, network and bare-IP blocks*
  (`network_exempt_paths`, default `/.well-known/`) is shared by the country rules, the Tor / VPN / datacenter rules
  and direct-IP blocking (which had `/.well-known/` hard-coded). The skip jumps only those three rule groups: the IP
  block list, access rules, URL rules, rate limits and the OWASP rules still apply on these paths. **Only plain
  validation fetches skip:** GET or HEAD, no query string (not even a bare `?`) and no request body; a POST or
  `/.well-known/x?rest_route=...` (which a front controller such as WordPress routes into the application) is checked
  like any other request - also for the country and direct-IP rules, which exempted any request before. The exempt-paths
  field on the Country page is gone; the Country and VPN & Datacenter pages show the list and link to Settings.
- An exempt path without a trailing `/` now covers only whole segments (`/.well-known` covers `/.well-known/x`, no
  longer `/.well-knownx`). Matching stays case-sensitive and decodes / normalises the path first, like every path rule;
  a path containing a backslash (or `%5c`) or `;` is never exempt, and entries with `;` are refused.
- After a plugin upgrade the watchdog regenerates the configuration once (within a minute), so rule fixes like this
  one take effect without saving a setting first.
- The Overview, and the save messages of the country, VPN & Datacenter and Settings pages, warn when a blocking
  country, network or direct-IP rule is on and no exempt path covers `/.well-known/acme-challenge/`
  ("Let's Encrypt renewals will fail"). When only requests to the server's IP address are affected (direct-IP
  blocking, or every site exempt from VPN & Datacenter) the warning is about IP-address certificates only; a URL
  allowlist entry does not help there, because direct-IP blocking runs before it.

### Upgrade notes
- The country exempt paths move to the new setting automatically (the old key is removed), so existing installs keep
  `/.well-known/` - and it now also applies to Tor / VPN / datacenter. Because direct-IP blocking always exempted
  `/.well-known/`, that entry is kept when direct-IP blocking is on even if it had been removed from the country list
  (it is then reachable from blocked countries too). Paths are stored in their normalised form. Entries the panel no
  longer accepts are dropped and logged, and the Overview and Settings show them until the list is saved again -
  in particular `/`, which would otherwise switch off the VPN & Datacenter and direct-IP rules for the whole site
  (it only switched off the country rules before), and entries with `;`.
- Your own exempt paths now also skip the VPN & Datacenter and direct-IP rules. Review them in Settings.

## [1.6.0] - 2026-12-10

### Security
- **Oversized request bodies are rejected (413) instead of partly inspected.** With `ProcessPartial` and a fixed 1 MB
  limit for bodies without files, an attack placed after more than 1 MB of form padding was not inspected (let through
  in Monitor mode). New setting *Non-file body limit* (default 1 MB); the total limit (incl. uploads) now defaults to
  64 MB, and installs still on the old default of 12 MB are raised to 64 MB so uploads that passed before keep
  passing. Sites switched Off and allow-listed IPs are not affected; Monitor mode sites are. Shown in the logs as
  *Request body too large*.
- **Path rules can no longer be dodged with encoded or unusual paths.** Apache 2.4.58 + ModSecurity 2.9.7 do not
  normalise the path before the plugin's rules run, so `/healthz/../?<attack>` matched a URL-allowlist entry and
  switched the WAF off, and `/%77p-admin/` or `/x/../wp-admin/` escaped an "only these IPs" rule on `/wp-admin/`. All
  path matches (URL allowlist, exclusions, exempt paths, access rules, rate rules, VPN/datacenter scope, direct-IP
  `/.well-known/`) now decode and normalise the path first; deny / limit / scope rules also ignore case.
- **Rate limits: `POST /wp-login.php/x.css` is no longer skipped as a "static file"** (PATH_INFO runs wp-login.php).
  Only GET/HEAD requests for a static extension without a script earlier in the path are treated as static.
- **Direct IP access:** a Host with a trailing dot (`203.0.113.5.`) or in numeric, hex, octal or short form is
  recognised as an IP address.
- **Custom rules use an allowlist** of rule directives (`SecRule`, `SecAction`, `SecMarker`, `SecRuleRemoveBy*`,
  `SecRuleUpdateTargetBy*`, `SecRuleUpdateActionById`), with line continuations parsed exactly like Apache. Other
  directives (e.g. `CustomLog "|command"`, which runs as root), `<...>` sections, `exec:`, `proxy:`, `@inspectFile`
  and changes to the plugin's own rules are refused. Existing custom rules that use other directives must be adapted
  before they can be saved again.
- **The log directory belongs to root.** `/www/server/modsec_waf/logs` was writable by the web server user while root
  wrote files there, so a compromised site could plant a symlink and make root overwrite any file. The directory is
  now root-only (migrated on upgrade: planted symlinks are removed), and root never follows a symlink or writes
  through a hard link when writing or truncating logs.
- **ModSecurity and the CRS are pinned and checksum-verified.** The build no longer falls back silently to old
  versions when the GitHub API fails: it installs ModSecurity 2.9.15 / CRS 4.31.0 (the versions CI tests), verifies
  SHA-256 checksums, never downgrades, takes "latest" only as an explicit opt-in, and switches a new CRS in only if
  `httpd -t` still passes (otherwise the previous one stays).
- Settings changes and applies are serialised by a lock (panel, watchdog and daily updates could apply at the same
  time), and a failed apply restores the previous configuration, include file and site-modes map in every case.

### Fixed
- After a country database update, per-site country rules are re-applied even when the global country rule is off.
- Uploads above the old 12 MB limit got an error 500 (ModSecurity 2.9.7 with `ProcessPartial`).
- The audit log is read in linear time (large logs were parsed in quadratic time).
- A corrupt settings file is kept as `config.json.corrupt-<time>` and logged instead of being silently replaced.
- More than 50 rate rules / 199 access rules now fail with a clear message instead of being dropped silently.

### Changed
- The plugin logs to `/www/server/modsec_waf/logs/openwaf.log`.
- The *Update CRS* button installs the pinned, tested CRS version.
- Monitor periods and numeric limits come from the backend (one source for UI and validation).

### Development
- CI: ruff (lint + format), mypy (Python 3.8), shellcheck, a headless UI smoke test, coverage, and a second end-to-end
  run against ModSecurity built by the plugin's own build script. New tests for the panel API, engine rollback and
  locking, path/Host evasion and body limits.
- Refactoring without behaviour change: rule-id table (`openwaf/ids.py`), generator split into sections, shared rule
  helpers (`openwaf/rules.py`), file/JSON/logging helpers in `openwaf/util.py`, type hints, UI helpers and CSS classes.

## [1.5.1] - 2026-12-10

### Changed
- VPN & Datacenter page: the list status and the **Download now** / **Update now** button are at the top (a banner when
  the lists are not downloaded yet), the page refreshes itself while downloading, and the sources are one line of links.

## [1.5.0] - 2026-12-10

### Added
- **VPN & Datacenter:** block or monitor Tor exit nodes, VPN networks and datacenter / hosting networks (lists from the
  Tor Project and X4BNet lists_vpn, updated daily by each server), on whole sites or only on chosen paths, with sites
  that can be excluded. Optional allowances for Google/Bing crawlers and Apple iCloud Private Relay. Log types *Tor*,
  *VPN*, *Datacenter*. Lists are merged into the fewest ranges (Apple's relay list 285k -> 14k), so all lists together
  add about 12 MB to Apache. Off by default.
- **Country database choice** (Settings): ip-location-db *user-country* (new default, updated daily, public domain) or
  DB-IP Lite (monthly). No automatic fallback: a failed download keeps the database in use and shows the error.
  Installs upgraded from 1.4 keep DB-IP until switched. The update job now runs daily and downloads only new versions.
- README section *Data sources & credits* with links to every project and list used.

### Changed
- Settings: longer explanations moved behind a **?** tooltip.

### Fixed
- The country list showed St Lucia and St Vincent twice.
- The panel's IP lookup kept using the previous country database after an update until the panel restarted.
- A blocked request is labelled by the rule that blocked it (e.g. *SQL injection*), not by a plugin rule that only
  logged it (e.g. a monitored VPN match).

## [1.4.0] - 2026-12-09

### Added
- **Block direct IP access** (Settings, **on by default**, also for existing installs): requests to the server's IP
  address or without a Host header are rejected with 403 and logged as "Direct IP access" - almost always scanners.
  Enforced in Monitor mode too. Requests from the server itself (127.0.0.1/::1), IPs on the allow list and
  `/.well-known/` are not affected.

## [1.3.0] - 2026-12-09

### Added
- **Access rules:** IP rules per site and/or path — Only these IPs / Block these IPs / Trust these IPs, with presets for
  admin and API paths. They apply even when a site is Off or a path is on the URL allowlist; the global allow list wins.
- **Monitor until:** Monitor mode (global or per site) can switch to Protection by itself after 3/7/14/30 days; the
  Sites page shows the countdown and the watchdog makes the switch and logs it.
- **Per-site anomaly threshold** on the Sites page (a gentler fix for noisy sites than Monitor or Off); the log labels
  use the site's threshold.
- **Per-site country rules with inheritance:** Default / Default + changes (also block, do not block) / Own rule /
  No country rule, on a new *Per-site rules* tab with the effective rule per site and a live preview when editing.
  Global changes flow to inheriting sites; changes made for the other global mode are ignored and flagged instead of
  silently flipping meaning. Sites with identical lists share one IP file and rule. Logs say "(global rule)" or
  "(site rule)".
- The *Per-site rules* tab lists each site with its setting only; the countries are shown in the edit dialog and on the
  *Global rule* tab.
- Sites page explains modes, paranoia levels, how new sites are protected and what is per site vs. global; each site
  shows its effective status; clearer "Default: …" labels.

### Fixed
- Domains added to a site in aaPanel were covered by the global mode until the next settings change when that site had
  its own mode. The watchdog now re-applies the configuration within a minute when sites or domains change.

## [1.2.0] - 2026-12-09

### Added
- **Apache update handling:** a watchdog (cron, every minute) notices when Apache is reinstalled or upgraded from the
  App Store. If Apache would no longer start with the old module it detaches the WAF to keep sites online, rebuilds the
  module for the new Apache and re-attaches automatically. A "Protection is OFF" banner with a *Rebuild now* button is
  shown while this happens. Can be turned off in Settings.
- **Log database size cap** (default 1 GB, Settings): the oldest events are deleted when the limit is reached and the
  disk space is reclaimed. The current size is shown in Settings.
- Dashboard **site filter**; site filters in logs now cover every domain of a site (e.g. `www.`).
- Automated tests (pytest) and CI: unit tests on Python 3.8 and 3.12, syntax checks, and an end-to-end job that runs
  the generated configuration on a real Apache + ModSecurity + OWASP CRS and sends real attacks.
- Apache-2.0 license, NOTICE, README, SECURITY policy.
- Tested on Ubuntu 24.04, Debian 12 and AlmaLinux 9 (aaPanel 8.0.8; prebuilt and source-compiled Apache 2.4.71).

### Fixed
- **Rate limiting disabled attack logging:** rate rules switched the audit log off for every request in their scope, so
  with the "All traffic" rule enabled blocked attacks were not logged (since 1.1.0). ModSecurity runs side effects on
  the first rule of a chain as soon as it matches; they now sit on the last rule, and the config linter enforces it.
- Rate-rule paths/regexes containing `\` were corrupted: aaPanel rewrites any request parameter named `path`
  (`\` → `/`). The parameter is now `rule_path`, and a test guards against reserved/rewritten parameter names.
- The engine build now fails clearly when yajl is missing (required for the JSON audit log) and enables the
  CRB/PowerTools repository on AlmaLinux/Rocky to install it.
- The watchdog waits for aaPanel's installer to finish before rebuilding the module, rebuilds at once for a new
  problem (repeats are throttled to every 30 min), and makes sure Apache is running after it detaches the WAF.
- Plugin upgrades: the panel kept the old `openwaf` modules in memory; they are now reloaded when their files change.
- The log size cap now really shrinks the database file (incremental vacuum was only freeing one page).
- The "Protection is OFF" banner is shown on every page (it was overwritten on pages that render later).

### Changed
- Renamed to **OpenWAF** (the internal plugin id stays `modsec_waf`, so upgrades keep working).
- Result labels: *Blocked*, *Blocked by server*, *Let through*, *Counted*, *Low score* replace "Would block".
- Code split into the `openwaf` package (config, generator, engine, collector, stats, watchdog, geo).

## [1.1.0] - 2026-12-09

### Changed
- "CC Protection" replaced by **Rate Limiting rules** that work like AWS WAF rate-based rules: per client IP, block only
  while over the limit, optional penalty ban, scope by site / path / method, Count mode, `Retry-After` header,
  one log event per episode. v1.0 settings are migrated automatically.

## [1.0.0] - 2026-12-09

### Added
- First version: builds ModSecurity 2 for aaPanel's Apache, installs OWASP CRS 4, per-site modes, dashboard,
  attack logs with request details, one-click exclusions, IP / country / URL lists, custom rules.
