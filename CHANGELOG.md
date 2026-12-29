# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.8.3] - 2026-12-30

### Upgrade notes
- This is the last upgrade by zip import: from 1.8.3 on, **Settings → Check now → Install update** installs newer
  releases from the panel (the `.sha256` comes from the same GitHub release: it detects a damaged download, not a
  tampered release - see SECURITY.md).

### Added
- **Install update**: when a newer release is known, the Overview banner and Settings offer *Install X.Y.Z*. After a
  confirmation the plugin downloads the release zip and its `.sha256` from GitHub (addresses built by the plugin,
  redirects only to GitHub's hosts, size limits), checks the SHA-256 and every zip entry, backs up the plugin, its
  settings, state and event database to `/www/server/modsec_waf/backups/` (the last two kept after a successful
  update, with `RESTORE.txt`), copies the new files and runs `install.sh install`. Progress: Settings → Logs →
  *Plugin update*. Never automatic.
- **Check now** (Settings): checks for a new release at once, at most once a minute; the result is shown even for a
  dismissed version. No request while the update notice is off.

### Changed
- `install.sh install` exits with an error when a step fails (folders, permissions, the cron file) instead of always
  reporting success.

## [1.8.2] - 2026-12-28

### Security
- **The country database update checks gains and losses for every country a rule uses**, blocked or allowed, IPv4
  and IPv6, per update and against the database in use 30 days ago. A country's change is counted on its own ranges
  before and after, and needs at least a /16 (IPv4) / a /32 (IPv6) to hold an update. These checks catch wholesale
  changes to the countries your rules use; they cannot detect a small range being moved from one country to another.
- If the copies the 30-day comparison uses are missing or cannot be read, a country database update is held until an
  admin accepts one. The first download, a switch of the source and the first update after upgrading from a version
  before 1.8 start the copies.

### Changed
- Country database limits per source, replayed on public history of both sources:
  - user-country: more than 10% of a country, or a /8 (IPv4) / a /20 (IPv6) or more, per update; more than 20%, or
    two /8s / two /20s, against 30 days ago.
  - DB-IP Lite: more than 30% of a country's IPv4, or four /8s or more, per update and against 30 days ago (one
    release a month; its releases move large parts of some countries at once). DB-IP's IPv6 is checked by the ranges
    check only: its monthly releases move very large IPv6 blocks between countries. These DB-IP limits are wider than
    in 1.8.1 (10% or a /8 per update, 20% or two /8s over 30 days), calibrated on its monthly releases.
- The copies for the 30-day comparison (`state/list-history/geo/`) hold IPv4 and IPv6. Copies kept by 1.8.0 / 1.8.1
  hold IPv4 only and are used for IPv4 until they are replaced (about 30 days).

## [1.8.1] - 2026-12-23

### Changed
- **OWASP CRS 4.32.0** (was 4.31.0), with the fixes for the published advisories GHSA-r5qm-vwh2-5phm and
  GHSA-xf3w-pvhr-9rj8.
- **ModSecurity 2.9.17** (was 2.9.15).
- Upgrading the plugin moves an installed rule set and ModSecurity module that are older than this release's versions
  to them, the rule set first, and loads them at once while the WAF is on. If Apache rejects the new configuration,
  the previous rule set / module stay in use. The new ModSecurity module is compiled on the server during the upgrade
  (missing build packages are installed first), so the upgrade takes longer than usual.
- With ModSecurity 2.9.17 a cut-off multipart request body is a body parse error: refused with 400 in Protection,
  passed on to the site and logged in Monitor (it was refused with 500 in both).
- CRS 4.32.0 split rule 942190: its `exec ... xp_cmdshell` and `select ... user(` checks are now rule 942570. An
  exclusion for 942190 needs 942570 as well.

### Fixed
- Rebuilding the ModSecurity module keeps the previous module if Apache does not accept the new one.
- If neither the new nor the restored rule set / module can be loaded during an upgrade because Apache rejects the
  configuration, the WAF is detached from Apache so the sites keep running. The build status and the panel log then
  say "WAF detached: protection is OFF". Waiting for another change to finish never detaches the WAF.

## [1.8.0] - 2026-12-22

### Security
- **Unattended list updates are held when they change far more than normal** (calibrated on a year of the real
  lists). A held update keeps the list or country database in use, shows the reason and what it changes, is checked
  again with the next download, and can be accepted by an admin - bound to its SHA-256, and beyond the hard limit only
  with an extra confirmation. Network lists: gross added address space per day and per 30 days (accepted copies under
  `state/list-history/`), entries added / removed, and a cooling-off after a hold. Monitor-mode Tor / VPN / datacenter
  rules may use a held list (in its own file), Block rules never. Country database: ranges, IPv4 addresses changing
  country, and the countries your rules use, per update and over 30 days against a stored copy; accepting a held
  database starts its 30-day budget again. One list update runs at a time.
- **Downloaded list entries are validated strictly before use**, also the IPs entered in the panel: only plain IP /
  CIDR text is accepted, special-purpose and over-broad ranges are dropped (and logged), and a list whose entries
  would merge into a too-wide range is refused - the list in use stays.
- **Rate limits now count every request reliably**, also with many rules and under parallel and slow requests. Each
  enabled rule keeps its own counter in one of three counter stores (ModSecurity's `resource`, `session` and `user`
  collections), the counters of deleted or disabled rules are removed, and a client record that still cannot be saved
  is reported on the Rate limiting page.
- Event details built from ModSecurity's messages about the request body no longer take rule metadata from the
  request data these messages quote.
- **A new log-only rule flags unusual multipart requests** (rule 4100133, *Protocol violation*). It never blocks and
  never logs request text.

### Added
- **Update notice.** Once a day, after the list update and in its own process, the plugin asks GitHub
  (`api.github.com`, one HTTPS GET with a generic User-Agent; GitHub sees the server's IP address) whether a newer
  release exists, and the Overview shows a banner with a link to its release notes, which can be dismissed per
  version. Nothing is downloaded or installed. Only a strict `vX.Y.Z` version is used from the answer; the link is
  built locally. Off in Settings (*Update notice*) or with `"update_check": false` - then no request is made.

### Changed
- At most **30 rate rules can be enabled** at the same time (50 can still be stored). On upgrade, rules beyond 30
  are disabled - never deleted - and listed on the Rate limiting page.
- Upgrading resets all rate-limit counters and lifts current bans once (the counters moved to new records).
- Changing a rate rule's action, limit, window or ban starts its counters afresh (an old ban never carries over).
- A rate-limit ban lasts at least until the window ends and is extended while the client keeps sending (each blocked
  request starts it again). A request that was already in progress when the ban started can shorten the ban of a
  client that then stays silent, down to the end of the window (ModSecurity writes back that request's copy of the
  expiry). Each request still in progress when a window ends extends the next window by 2 seconds, however long it
  ran past the window's end (measured in CI); several such requests add up.
- Custom rules that use `setrsc` / `initcol:resource`, `setsid` or `setuid` get a warning when saved: the rate limits
  use these collections.

### Fixed
- **Requests with a JSON, XML or multipart body ModSecurity cannot parse were invisible in the plugin.** A cut-off
  (incomplete) body is refused by the engine itself with HTTP 500 before any rule runs - in Monitor mode too - so it
  had no rule id and was not stored; it is now logged as *Blocked* with the new type **Body parse error**. A body found
  malformed while it is read gets 400 from the parse-error rule in Protection mode (same type); in Monitor mode it is
  passed on to the site with its body uninspected, and a new log-only rule (4100140) now records that (*Let through*,
  *Body parse error*). When the OWASP rules also matched, the event keeps the attack and all rule ids. The README and
  the Monitor-mode tooltip describe both cases.
- **Downloads failed with `CERTIFICATE_VERIFY_FAILED` on some aaPanel installs** (#4): the panel's Python can be linked
  to an OpenSSL whose default CA file does not exist, so the country database and every network list failed to
  download. Downloads now add the system CA bundle (Debian/Ubuntu, RHEL family, SUSE paths) to Python's defaults and
  fall back to the `certifi` bundle only when no system bundle can be used (none exists, or each one is skipped or
  does not load); a bundle not owned by root or writable by others is
  skipped. Certificate and host name checks stay on. Both list logs name the bundle in use, and a failed certificate
  check says what to do (install `ca-certificates`, or add an HTTPS-inspecting proxy's root certificate; a host name
  mismatch has its own message) - in Settings for the country database (both sources) and, new, on the VPN &
  Datacenter page for each network list whose last download failed.

## [1.7.0] - 2026-12-15

### Security
- Paths in rules (URL allowlist, exclusions, access and rate rules) are compared after URL-decoding, so an encoded
  control character (`%0a`, `%0d`, `%00`, ...) would have become a line break inside the generated rule. Such paths are
  refused when saved, and the rule generator refuses them as well (the apply fails and the previous configuration
  stays). Matters most for *Exclude field*, which takes the path from a request: only plain paths (no %-encoding,
  `//`, `/./`, `/../`) are taken over.
- **Rule ids and tags are read only from ModSecurity's own part of a log message.** ModSecurity writes argument names
  unescaped into the message text, so a client could send a parameter named like `a"b[id "4100123"][tag
  "modsec_waf/direct-ip"]x` and its blocked attack was filed as a direct-IP denial (and, with summarising on, folded
  into one row). The id, tags, severity and message now come only from the metadata after the last `[file "...`, which
  ModSecurity escapes; such names are also never offered by *Exclude field*.
- The VPN & Datacenter path scope refuses encoded control characters like the other path settings.

### Added
- **Preview before switching to Block.** Before a change that blocks more - Protection mode globally or for one site,
  a country rule, a VPN & Datacenter type set to *Block*, direct-IP blocking switched on - a dialog shows what the last
  1-30 days would have looked like: requests and client IPs by rule, top IPs and paths, and warnings for certificate
  validation paths (Let's Encrypt), **likely real users** (clients with mostly successful traffic, e.g. staff on a VPN)
  and admin / login paths. Protection mode is previewed from the attack log (*Let through* events); the country, network
  and direct-IP rules - which have no events while they are off - from the sites' access logs, each client IP checked
  against the country database and the downloaded lists, following the plugin's rule order, exempt paths and
  allowances. The access logs are read like every file root reads from a web-user directory (no symlinks or hard
  links), only their newest 64 MB (128 MB in all, aggregated while reading), and the preview says which period they
  really cover. At most 200,000 distinct requests are evaluated per preview (anything beyond is reported as not
  evaluated), and only one preview runs at a time. Per-site country rules have no preview yet.
- **Matched field per event and *Exclude field*.** The field each OWASP rule matched (e.g. `ARGS:comment`) is stored
  with the event - only the name, never the value - and shown in Attack Logs. *Exclude field* in the event details
  proposes an exclusion of that field from exactly the rules that matched it, on that exact path and (optionally) site,
  with the generated rule and its effect on the last 30 days (events touched, and how many would have stayed under the
  threshold). Field names come from the request: only plain names (letters, digits, `_ - . [ ]`, no `/`, which
  ModSecurity would read as a regular expression) are stored and offered; the name is taken from ModSecurity's own
  "at ARGS:x" wording, or for libinjection rules from the first "found within" of the log data, never from the
  matched value.
- **Slow requests:** the WAF processing time of every logged request (the audit log stopwatch, phases 1-5) is stored;
  Attack Logs → *Slow requests* lists the slowest paths and rules and sorts the events by it. It is the time
  ModSecurity spent, not the response time of the site, and only logged requests have it (the full request duration
  would need `%D` in aaPanel's access-log format, which the plugin leaves alone). CSV export has the new columns.
- **Summarise list denials** (Settings, off by default): country, direct-IP and Tor / VPN / datacenter denials can be
  stored as one row per IP, rule and site per hour with a counter (`×N`), with the first request's details. Statistics,
  charts and top lists add up the counters, so they still count every request. A summarised row keeps its first five
  paths with their counts (the rest as "other paths"), so *Top targeted URLs* and search still find them.
- The Overview warns when Monitor mode has no end date (globally or for a site).

### Changed
- **Attack first, lists as tags.** When a list rule only logged (e.g. VPN or Datacenter in Monitor) and the OWASP rules
  scored the same request over the threshold, the event's type was the list (*VPN*); it is now the attack (*XSS*), and
  the list is shown as a tag. A new **Networks** filter in Attack Logs finds both. A single OWASP match below the
  threshold does not change the label.
- **One daily update for the country database and the network lists** (`lib/lists.py`, 04:23) instead of two cron jobs
  that each reloaded Apache: the configuration is re-applied once, and only when a list that is in use changed (an
  unchanged network list is no longer rewritten). A re-apply that was skipped (busy) or failed is retried by the next
  run. The *Update now* buttons work as before.

### Upgrade notes
- Run `bash install.sh install` in the plugin directory after copying the files (as for every release) so the cron
  file gets the single daily job; until then the old two jobs keep working.
- The events database gets new columns on first use. The collector then re-labels existing events (attack first,
  network tags, matched fields) in batches of 5,000 per minute; their result (blocked / let through) is kept as it
  was. Events from before 1.7 have no WAF time.
- Summarising is off: nothing changes in what is logged until you switch it on.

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
