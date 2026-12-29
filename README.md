# OpenWAF for aaPanel

**A free web application firewall plugin for [aaPanel](https://www.aapanel.com/) (Apache)**, built on
[ModSecurity 2](https://github.com/owasp-modsecurity/ModSecurity) and the [OWASP Core Rule Set](https://coreruleset.org/).
Install it from a zip and manage everything from the panel: per-site protection, attack logs with full request
details, one-click false-positive fixes, IP and country rules per site, access rules for paths, and AWS-style rate
limiting.

[![CI](https://github.com/zeeemughal/openwaf-aapanel/actions/workflows/ci.yml/badge.svg)](https://github.com/zeeemughal/openwaf-aapanel/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/zeeemughal/openwaf-aapanel)](https://github.com/zeeemughal/openwaf-aapanel/releases)

> Works on aaPanel 8 with Apache 2.4 (see [tested platforms](#tested-platforms)). **Nginx is not
> supported yet.** Start in **Monitor mode** and review the logs before switching a site to Protection. Read the
> [limitations](#limitations) before using it behind Cloudflare or another CDN.

![Dashboard](docs/screenshots/overview.png)

**Quick start:** download `modsec_waf-<version>.zip` from the
[latest release](https://github.com/zeeemughal/openwaf-aapanel/releases/latest), import it in aaPanel under
**App Store → Third-party apps → Import plugin**, open **OpenWAF** and switch it on. It starts in Monitor mode, so
nothing is blocked until you decide. Details in [Install](#install).

Questions, bugs or ideas: open an [issue](https://github.com/zeeemughal/openwaf-aapanel/issues). Security problems:
see [SECURITY.md](SECURITY.md). Using Traefik or Dokploy instead of aaPanel? See the sister project
[OpenWAF for Traefik](https://github.com/zeeemughal/openwaf-traefik).

## Contents

[Features](#features) · [Requirements](#requirements) · [Install](#install) · [Sites, modes and paranoia](#sites-modes-and-paranoia) ·
[Attack logs](#attack-logs) · [Access rules](#access-rules) · [Country rules](#country-rules) ·
[Preview before blocking](#preview-before-blocking) · [Rate limiting](#rate-limiting) · [How it works](#how-it-works) · [Update notice](#update-notice) · [Limitations](#limitations) ·
[Tested platforms](#tested-platforms) · [Development](#development) · [License](#license-and-credits)

## Features

**Protection**
- **One-click engine install** – compiles ModSecurity 2 for aaPanel's own Apache and installs OWASP CRS 4. Your sites
  are not affected until you switch the WAF on.
- **New sites are protected automatically** with the default mode, paranoia level and threshold.
- **Per-site control** – Protection, Monitor or Off per site, with its own paranoia level (1–4) and anomaly threshold.
- **Monitor until…** – Monitor for 3/7/14/30 days and the site (or the whole server) switches to Protection by itself.
  The Overview warns while Monitor mode has no end date.
- **Preview before blocking** – before you switch a site or the server to Protection, or set a country rule, VPN &
  Datacenter or direct-IP blocking to block, the panel shows what the last 1–30 days would have looked like: requests and
  client IPs by rule, top IPs and paths, and warnings for certificate validation (Let's Encrypt), likely real users and
  admin / login paths.
- **Rule categories** – turn whole OWASP CRS categories on or off (SQL injection, XSS, RCE, LFI/RFI, PHP, Java,
  scanners, protocol, data leakage in responses…).
- **Custom ModSecurity rules** with a syntax check before anything is applied.

**Access control**
- **Access rules** – for one site and/or path: *only these IPs* (lock `/wp-admin` or `/api/` to the office),
  *block these IPs*, or *trust these IPs*. Presets for admin and API paths.
- **IP allow / block lists** (IPv4/IPv6, CIDR) for all sites, and a **URL allowlist**.
- **VPN & Datacenter** – block or monitor **Tor** exit nodes, **VPN** networks and **datacenter / hosting** networks (where
  most bots run), on whole sites or only on chosen paths (e.g. login pages); optional allowances for Google/Bing crawlers
  and Apple iCloud Private Relay. Lists update daily.
- **Block direct IP access** (on by default) – requests to the server's IP address or without a hostname are rejected;
  that is almost always scanners.
- **Country rules** – block or allow-only selected countries globally, and **per site with inheritance**: follow the
  global rule, add or remove countries, use an own rule, or no country rule. Choice of country database:
  **ip-location-db user-country** (default, updated daily, public domain) or **DB-IP Lite** (updated monthly).
- **Rate limiting** like AWS WAF rate-based rules – per client IP, blocked only while over the limit, optional ban,
  scoped by site / path / method, *Count* mode for safe tuning, `Retry-After` header, presets for login pages and APIs.
  Parallel and slow requests are counted correctly, and up to 30 rules can be enabled at once.

**Visibility**
- **Dashboard** – blocked vs. let-through attacks over time, attack types, top IPs / rules / URLs / countries, filter
  by site and date range.
- **Attack logs** – every event with the full request (headers, body), every matched rule and the exact field that
  triggered it; clear result labels; search, filter, CSV export.
- **False-positive fixes in one click** – from any event: turn off a rule (or a whole tag) for one field, one URL, one
  site or everywhere, or *Exclude field*: stop checking just the matched field with just the rules that matched it, on
  that exact path and site, with a preview of the generated rule and of the events it affects.
- **Slow requests** – how long ModSecurity spent on each logged request, the slowest paths and rules.
- **Built-in explanations** of modes, paranoia levels, thresholds and what is per site vs. global.

**Safety and maintenance**
- **Every change is tested** with `httpd -t` and rolled back if Apache would not accept it.
- **A missing or broken module can never stop Apache** (guarded include).
- **Watchdog** – after Apache is reinstalled or upgraded from the App Store it keeps your sites online, rebuilds the
  module and re-attaches the WAF automatically; new domains added to a site are picked up within a minute.
- **Checked list updates** – every entry of a downloaded IP list or country database is checked, and an unattended
  update that changes far more than normal is held for your review while the list in use stays (see
  [Country database](#country-database) and [VPN & Datacenter](#vpn--datacenter)).
- **Update notice** – a banner on the Overview when a newer release exists (one request a day to GitHub; can be
  turned off), *Check now* in Settings, and *Install update*: one click (and a confirmation) downloads the release,
  checks its SHA-256, backs up and upgrades (see [Update notice](#update-notice)).
- **Log database size cap** (default 1 GB) and retention in days.
- **Clean uninstall** – the plugin detaches from Apache first, then removes everything it installed.

| Sites | Attack logs |
|---|---|
| ![Sites](docs/screenshots/sites.png) | ![Logs](docs/screenshots/logs.png) |

| Access rules | Event details |
|---|---|
| ![Access rules](docs/screenshots/access-rules.png) | ![Details](docs/screenshots/detail.png) |

| Rate limiting | Country rules per site |
|---|---|
| ![Rate limiting](docs/screenshots/rate-limiting.png) | ![Country rules per site](docs/screenshots/country-sites.png) |

## Requirements

- aaPanel 8.x (tested with 8.0.8)
- **Apache 2.4** installed from the aaPanel App Store (Nginx is not supported yet)
- Ubuntu 24.04, Debian 12 or AlmaLinux 9 (see [tested platforms](#tested-platforms)). On AlmaLinux/Rocky 9 aaPanel
  compiles Apache from source and needs the **CRB** repository: `dnf config-manager --set-enabled crb` before
  installing Apache from the App Store.
- Internet access during installation (ModSecurity, CRS and the country database are downloaded) and ~300 MB free disk
- Build tools are installed automatically (`build-essential`/`gcc`, libxml2, yajl, curl and pcre2 development packages)

## Install

1. Download `modsec_waf-<version>.zip` from the [latest release](https://github.com/zeeemughal/openwaf-aapanel/releases),
   or build it yourself with `tools/package.sh` (creates `dist/modsec_waf-<version>.zip`).
2. In aaPanel open **App Store → Third-party apps → Import plugin** and select the zip.
3. Open **OpenWAF**. The engine build starts automatically and takes 1–3 minutes.
4. Turn the WAF on. It starts in **Monitor mode**: attacks are logged as *Let through* but nothing is blocked.
   Tip: under **Rules & Exclusions** choose *Monitor for 7 days*, so it switches to Protection by itself.
5. Use your sites normally for a while and check **Attack Logs**. For each false positive, open the event and click
   *create exclusion*.
6. Switch sites (or everything) to **Protection** mode.

**Upgrade:** click *Install update* in the Overview banner or in Settings (see [Install update](#install-update)), or
import the newer zip the same way. Settings and logs are kept, older settings are migrated.

**Uninstall:** App Store → OpenWAF → Uninstall. The plugin detaches itself from Apache first, then removes the module,
its data and its cron jobs.

## Sites, modes and paranoia

| Mode | What happens to an attack |
|---|---|
| **Protection** | Blocked (HTTP 403) and logged |
| **Monitor** | Logged as *Let through*, but reaches the site — use it on a new site to find false alarms first. Optionally for 3/7/14/30 days, then Protection |
| **Off** | The WAF ignores the site (no inspection, no logs, IP and country lists do not apply). Access rules still apply |
| **Default** | Follows the global mode (Rules & Exclusions) |

**Paranoia level** sets how strict the OWASP rules are: **1** (recommended, very few false alarms), **2** (more rules,
some tuning), **3** (strict, expect false alarms), **4** (paranoid, needs a lot of tuning). Higher levels *add* rules,
so raise it one step at a time and watch the logs.

**Anomaly threshold:** each matching rule adds points (critical 5, error 4, warning 3, notice 2); a request is blocked
when it reaches the threshold (default 5). A higher per-site threshold is a gentler fix for a noisy application than
Monitor or Off.

**New sites are protected immediately** with the defaults — the WAF runs for the whole Apache server, not per vhost.

| Per site | All sites |
|---|---|
| Mode, paranoia, threshold, country rule; access rules, rate rules and exclusions can be limited to a site | IP allow/block lists, URL allowlist, rule categories, engine and log settings |

## Attack logs

| Label | Meaning |
|---|---|
| **Blocked** | Stopped by the WAF |
| **Blocked by server** | Over the WAF threshold, but Apache rejected it itself first (e.g. aaPanel denies `.env`/`.git`) |
| **Let through** | An attack that reached the site because the site is in Monitor mode |
| **Counted** | A rate-limit rule in Count mode (logged only, by design) |
| **Low score** | Matched rules but stayed under the blocking threshold (stored only if enabled in Settings) |

Attack types include the OWASP categories (SQL injection, XSS, …) and the plugin's own rules: *IP block list*,
*Access rule*, *Direct IP access*, *Country block*, *Tor*, *VPN*, *Datacenter* and *Rate limit*. Note that only the
OWASP attack rules follow Monitor mode; IP, access, direct-IP, country, VPN/datacenter and rate rules have their own
actions and block when set to block.

**Unusual multipart requests:** rule 4100133 logs multipart requests with unusual file parts as *Protocol violation*
(*Let through*). It only logs - it never blocks, also in Protection mode - and never stores request text.

**Body parse error:** ModSecurity treats a JSON, XML or multipart request body it cannot parse in two ways:
- a body that is **cut off** (incomplete - it ends before the JSON or XML structure does) is refused by the
  engine itself with HTTP 500 before any rule runs, **in Monitor mode too** - logged as *Blocked*. From ModSecurity
  2.9.17 on, a cut-off multipart body is handled like a malformed one (next point); older versions refuse it with 500;
- a body found **malformed while it is read** (e.g. a syntax error in the middle of JSON, a broken multipart part
  header) is refused with 400 by the plugin's parse-error rule in Protection mode (*Blocked*), and in **Monitor mode
  passed on to the site with its body uninspected** - logged as *Let through* (rule 4100140).

Both get the type *Body parse error*; when the OWASP rules also found an attack in the rest of the request (e.g. the
query string), the event is that attack, with all its rule ids.

Each event shows the request line, headers and body, every matched rule with the matched data and the field that
triggered it, and buttons to block or allow the IP or create an exclusion.

**Attack first, lists as tags.** When a request matched a list rule that only logs (e.g. *VPN* or *Datacenter* in
Monitor) *and* the OWASP rules scored it over the threshold, its type is the attack (e.g. *XSS*) and the list shows as a
tag next to it; the **Networks** filter finds both. Existing events are re-labelled after the upgrade (in batches, by the
collector).

**Matched field and *Exclude field*.** The field the deciding OWASP rule matched (e.g. `ARGS:comment`) is stored with
the event (only the name, never the value) and shown in the list. In the event details every matched rule shows its
field and an *Exclude field* button: it proposes an exclusion of that field from the rules that matched it, on exactly
that path (and site), shows the generated rule and how many events of the last 30 days it affects - and how many of
them would have stayed under the threshold. Field names come from the request, so only plain names (letters, digits,
`_ - . [ ]`) are offered; anything else must be written by hand in *Rules & Exclusions*.

**Slow requests** (button in Attack Logs) lists the slowest logged requests, paths and rules by **WAF time**: the time
ModSecurity itself spent on the request (the audit log stopwatch, phases 1–5) - what the OWASP rules cost, not the
response time of the site. Only logged requests have it: ModSecurity writes nothing for clean requests, and the full
request duration would need `%D` in aaPanel's access-log format, which the plugin does not change. Events from before
1.7 have no time.

**Summarise list denials** (Settings, off by default): country, direct-IP (bare IP / no Host) and Tor / VPN / datacenter
denials are often almost all of the log. With it on, repeats from the same IP for the same rule and site within an hour
only raise a counter (`×N` in the list); the first request is kept with its details, and the dashboard and statistics
still count every request; a summarised row keeps its first five paths with their counts, so *Top targeted URLs* and
search still find them.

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

## Country rules

The **global rule** (Off / Block selected / Allow only selected) applies to every site. On the *Per-site rules* tab each
site can use:

| Setting | Effect | Example (global: block CN, RU) |
|---|---|---|
| **Default** | Exactly the global rule | blocks CN, RU |
| **Default + changes** | Global rule plus "also block" and minus "do not block" | also block IR, KP → blocks CN, IR, KP, RU; do not block CN → blocks RU |
| **Own rule** | Its own block or allow-only list; ignores the global rule | allow only GB, PK |
| **No country rule** | No country check for this site (the rest of the WAF still applies) | – |

Changes to the global list reach *Default* and *Default + changes* sites automatically. If the global rule is switched
between *block* and *allow only*, a site's changes would change meaning, so they are ignored (the site follows the
global rule) and flagged until you review them. Private / LAN addresses are always allowed in allow-only mode, and
the [exempt paths](#exempt-paths) (default `/.well-known/` for certificate renewals) are reachable from every country.

## Country database

The Settings page (section *Country database*) lets you pick the database used for country rules, log countries and IP lookups:

| Database | Updated | License | Notes |
|---|---|---|---|
| **[ip-location-db](https://github.com/sapics/ip-location-db) user-country** (default) | daily | public domain (PDDL) | Built from internet routing data and the locations networks publish themselves (RFC 8805 geofeeds), so mobile, Apple iCloud Private Relay and cloud networks are usually located correctly. |
| **[DB-IP Lite](https://db-ip.com)** | monthly | CC BY 4.0 | The database used up to v1.4. |

Each server downloads the chosen database itself and checks for a new version daily. A failed download keeps the
database in use and shows the error in Settings; there is no automatic fallback to the other database.
Installs upgraded from v1.4 keep DB-IP until you switch.

Downloads (country database and the VPN & Datacenter lists) always check the server's certificate. Some aaPanel
installs run the panel on a Python whose own CA file is missing; the plugin then also loads the system's CA bundle
(`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, ...) and, only if none can be used, the
`certifi` bundle that comes with aaPanel's Python. A bundle file that is not owned by root or is writable by others is
skipped. The list logs (Settings -> Logs) name the bundle in use; a failed download is shown in Settings (country
database) and on the VPN & Datacenter page (each list), with what to do: for *no usable CA certificates* install the
`ca-certificates` package, or - when a proxy or firewall inspects HTTPS - add its root certificate to the system CA
bundle; a certificate for another host name points to a wrong DNS answer, a captive portal or a proxy.

In a check against Apple's published iCloud Private Relay locations (41,845 IPv4 ranges, December 2026),
user-country matched 100%, DB-IP Lite 45% (Pakistan 0%, UK 17%).

**Unattended updates are checked.** The daily update applies a new country database or network list by itself only
when it looks like normal churn. An update that changes far more is **held**: the version in use stays, the reason
and what the update changes are shown (Settings for the country database, the VPN & Datacenter page for the lists),
and the next download is checked again - a normal one applies by itself. You can accept a held update after looking
at it (the button is bound to the SHA-256 shown, so a different update is never applied by mistake). Held:
- a network list that adds more address space than about half the list or one /8 (IPv4) / /23 (IPv6) in a day (more
  for a list that could not be updated for a while), more than two /8s within 30 days, or adds / removes more than half
  of its entries; for 30 days after a hold, a list may take over less than half a day's allowance of the held space.
  Only failed downloads (network, server) let the allowance grow - a download the source got wrong does not. Monitor
  mode may already use a held Tor / VPN / datacenter list (it blocks nobody); Block always uses the list in use. Even an
  accepted update may not add more than four /8s (IPv4) / a /20 (IPv6) unless you also confirm "beyond the hard limit";
- a country database (same source as the one in use) with far fewer or more ranges, or more than 10% of all IPv4
  addresses changing country (estimated from the countries' totals; 5% against the database in use 30 days ago), or
  a country your rules use that loses or gains too much of its addresses, and at least a /16 (IPv4) / a /32 (IPv6). Gains and losses are checked for every
  country a rule uses, blocked or allowed, IPv4 and IPv6, counted on the country's own ranges before and after:

  | Source | Per update | Against 30 days ago |
  |---|---|---|
  | user-country | more than 10%, or a /8 (IPv4) / a /20 (IPv6) or more | more than 20%, or two /8s / two /20s or more |
  | DB-IP Lite (IPv4 only) | more than 30%, or four /8s or more | the same (one release a month) |

  DB-IP's IPv6 is checked by the ranges check only: its monthly releases move very large IPv6 blocks between
  countries, so a per-country limit would hold almost every release. The 30-day comparison uses copies of the
  per-country ranges in use (under `state/list-history/geo/`, at most one a week); if they are missing or cannot be
  read, updates are held until you accept one. These limits were replayed on public history of both sources: with
  every country in use, user-country (60 daily updates, October - December 2026) would have been held only for a few
  small countries that change often; DB-IP (27 monthly releases) moves large parts of some countries at once (GB -27%
  and CA -26% of their IPv4, the US up to 3.1 /8s in one release), and 5 of its 27 releases would have been held, all
  for small countries. These checks catch wholesale changes to the countries your rules use; they cannot detect a
  small range being moved from one country to another. The first download, and a switch to the other source, are not
  compared with anything: every entry is still checked, and Settings shows "new baseline" for 30 days.

## VPN & Datacenter

| Type | Covers | Source |
|---|---|---|
| **Tor** | Tor exit nodes | [Tor Project](https://www.torproject.org) [exit list](https://check.torproject.org/torbulkexitlist) |
| **VPN** | Commercial VPN providers (includes Apple iCloud Private Relay unless allowed) | [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) (MIT) |
| **Datacenter** | Cloud and hosting networks — AWS, Google Cloud, Azure, OVH, Hetzner, DigitalOcean… (includes the VPN list) | [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) (MIT) |

Each type is **Off / Monitor / Block**. Like country and IP rules they apply in Monitor mode too. Optional allowances
(ticked by default): **Google and Bing crawlers** ([Google](https://developers.google.com/search/apis/ipranges/googlebot.json) /
[Bing](https://www.bing.com/toolbox/bingbot.json) published ranges; they run in Google / Microsoft datacenters) and
**Apple iCloud Private
Relay** ([Apple's published ranges](https://mask-api.icloud.com/egress-ip-ranges.csv); normal iPhone / Safari users). Scope: whole sites, or only the paths you list (e.g. `/wp-login.php`), with sites
you can exclude. Lists are downloaded by each server and updated daily (about 1.5 MB after merging); a missing list is simply skipped.
Detection is network-based and approximate: corporate VPNs and cloud desktops can be caught, and **residential proxies
are not detected** (that needs a paid feed).

![VPN & Datacenter](docs/screenshots/vpn-datacenter.png)

## Exempt paths

*Settings → Paths that skip country, network and bare-IP blocks* is one list shared by the **country rules**, **VPN &
Datacenter** (Tor / VPN / datacenter) and **direct IP** blocking. Requests to these paths are not checked by those
three rule groups; everything else still applies to them (IP block list, access rules, rate limits, OWASP rules).
Only plain validation fetches skip: GET or HEAD without a query string or request body. A POST, or
`/.well-known/x?rest_route=...` that a front controller would route into the application, is checked like any other
request.

The default is `/.well-known/`: Let's Encrypt and other certificate validators connect from cloud datacenters in
many countries (and to the server's IP address for IP certificates), so without it HTTP-01 renewals fail as soon as
a country, datacenter or direct-IP rule blocks. The Overview warns when a blocking rule is on and nothing covers
`/.well-known/acme-challenge/`. A path ending in `/` covers everything below it; any other path covers itself and
everything below it as a whole segment (`/.well-known` never covers `/.well-knownx`). Matching is case-sensitive and
done after URL-decoding and normalisation, so `/.well-known/../wp-login.php` is not exempt; a path containing a
backslash (or `%5c`) or `;` is never exempt.

## Preview before blocking

Before a change that blocks more, the panel shows what it would have done in the last 1, 3, 7, 14 or 30 days, and
you confirm or cancel:

| Change | Data the preview uses |
|---|---|
| Protection mode, globally (Overview, Rules & Exclusions) or for one site (Sites) | The attack log: every *Let through* event over the threshold would have been blocked. Sites with their own mode are not changed by the global mode. |
| Country rule (block / allow-only) | The sites' access logs (`/www/wwwlogs`), each client IP looked up in the country database |
| VPN & Datacenter: a type set to *Block* | The access logs, each client IP checked against the downloaded Tor / VPN / datacenter lists |
| Direct IP blocking switched on (Settings) | The default site's access log |

The access-log previews follow the order of the plugin's rules (allow list, access rules, direct IP, URL allowlist,
sites Off, IP block list, country, then networks) and the exempt paths and allowances (crawlers, iCloud Private Relay,
exempt sites, path scope), and count only requests that the current settings let through. Warnings:

- **Certificate validation** – requests to `/.well-known/acme-challenge/` or `/.well-known/pki-validation/` that would
  be blocked (renewals would fail).
- **Likely real users** – clients with mostly successful requests (at least 5, and at least half of their requests),
  e.g. staff on a VPN or a cloud desktop. Allow them first (allow list or an access rule).
- **Admin / login paths** – check that none of the clients is you.

It is an estimate: access logs have no headers or bodies (a GET / HEAD is taken to have no body), the default site's
log has no host name (its requests answered with the deny status count as already denied by direct-IP blocking, the
others as other host names), at most 200,000 distinct requests are evaluated, and only the newest 64 MB of each log,
128 MB in all, are read (one preview at a time) - the preview says which
period the logs really cover. Logs that aaPanel has already rotated away are not read. Per-site country rules
(Country → Per-site rules) have no preview yet; the global rule has.

## Rate limiting

Rules count requests per client IP in a fixed window (10 s – 10 min). A client over the limit is blocked until the
window ends and is then allowed again automatically — the same behaviour as AWS WAF rate-based rules. Add a **ban**
only for brute-force targets such as login pages. Use **Count** to try a rule without blocking anybody. Blocked
clients get `429` with a `Retry-After` header; one log event per client and episode keeps the logs readable.

Counting is approximate: under heavy parallel load a few percent over the limit can get through (ModSecurity 2's
shared counters). Visitors behind one shared IP (offices, mobile carriers) count as one client.

Up to 50 rules can be stored and **30 enabled at the same time**. ModSecurity keeps a client's counters in records of
a fixed maximum size (about 1 KB); a record that grows beyond it is silently not saved, and the client is then not
counted at all. So each enabled rule keeps one counter, the rules are spread over three counter stores (at most 10
each, checked against the worst case: a full IPv6 address and the largest values), and the counters of a deleted or
disabled rule are removed from a client's record until they would have expired. Should a record still fail to save,
the Rate limiting page says so (from Apache's error logs); *Reset all counters* clears it. The stores are ModSecurity's
`resource` (via `setrsc`), `session` and `user` collections (keyed `rl:<client IP>`), whose parallel updates ModSecurity merges -
custom rules should not use `setrsc` / `initcol:resource`, `setsid` or `setuid` (the panel warns). A ban lasts at least as long as
the window, and is extended while the client keeps sending (each blocked request starts it again). One limitation of
ModSecurity 2: a request that was already in progress when the ban started writes back its own copy of the ban's
expiry when it ends, so a client that then stays silent can be released at the end of the window instead of the end
of the ban. Counting itself holds under parallel and slow requests: requests counted at the same time all count, and
a request still in progress (even from an earlier window, or for another rule) never undoes a count or ends a block
before its window ends. Each request still in progress when a window ends extends the next window by 2 seconds,
however long it ran past the window's end; several such requests add up - stricter, never looser. Changing a rule's action, limit, window or ban starts its counters afresh.

## How it works

```
Browser ─▶ Apache ─▶ ModSecurity 2 ─┬─ OpenWAF rules: global allow list → access rules → direct-IP block → URL allowlist / sites Off
                                    │                → IP block list → country → Tor/VPN/datacenter → rate limits → site modes
                                    ├─ OWASP CRS 4 (anomaly scoring, paranoia levels 1-4)
                                    └─ JSON audit log ─▶ collector (cron, 1 min) ─▶ SQLite ─▶ dashboard / logs
```

- The plugin's Apache include is `/www/server/panel/vhost/apache/0.modsec_waf.conf`; it loads the module only when the
  module file exists (`<IfFile>`), so a missing module can never stop Apache.
- All generated configuration lives in `/www/server/modsec_waf/conf` and is rebuilt from the settings on every change.
- A watchdog (cron, every minute) keeps Apache and the module in step, re-applies the configuration when sites or
  domains change, and ends Monitor periods.
- One daily job (04:23, `lib/lists.py`) updates the country database and the VPN & datacenter lists and re-applies the
  configuration **once**, and only when a list that is in use changed (logs: Settings → Logs, as before).
- Every change is applied under one lock (panel, watchdog and the daily updates never apply at the same time); the new
  configuration is tested with `httpd -t` and everything (conf directory, include file) is rolled back if it fails.
- Request bodies over the limits (Settings: total incl. uploads, default 64 MB; without files - forms, JSON, XML -
  default 1 MB) are **rejected with 413**, never inspected only in part. They show up in the logs as *Request body
  too large*.
- Paths in rules (URL allowlist, exclusions, access rules, rate rules, exempt paths) are compared after URL-decoding and
  normalisation, so `/%77p-admin/`, `//wp-admin/` and `/x/../wp-admin/` all count as `/wp-admin/`.
- `/www/server/modsec_waf/logs` is writable by root only; the plugin's own log is `logs/openwaf.log`.

## Update notice

Once a day, after the list update (in its own process, so the lists never show as updating meanwhile), the plugin asks
GitHub whether a newer release of the plugin exists and, if so, shows a banner on the Overview with a link to its
release notes (Dismiss hides it until the next release). The check itself never downloads or installs anything, and
never touches rules or Apache. **Check now** (Settings) asks at once - at most once a minute, because GitHub's limit for
unauthenticated requests is shared by everything behind the same IP address - and shows the result in Settings even for
a dismissed version.

- **What is sent:** one HTTPS GET to `api.github.com` (certificate checked, no redirects, 10 s for the whole request)
  with a generic User-Agent `openwaf-update-check` - no install id, host name, version or configuration. GitHub sees
  the server's IP address.
- **What is used from the answer:** only the version (`vX.Y.Z`, strictly checked) and its date; the link is built by
  the plugin, never taken from the answer.
- **Turning it off:** Settings → *Update notice*, or `"update_check": false` in the configuration - then no request is
  made at all (also not by *Check now*). A settings file that cannot be read also means no request.

### Install update

When a newer release is known, the banner and Settings show **Install X.Y.Z**. Nothing is installed without that
click and its confirmation. The update runs in the background (Settings → Logs → *Plugin update* shows its progress)
and does what a manual upgrade does:

1. Downloads `modsec_waf-X.Y.Z.zip` and `modsec_waf-X.Y.Z.zip.sha256` from the GitHub release. The addresses are built
   by the plugin from the version (only a version newer than the installed one); redirects are followed only to
   GitHub's own hosts; both files have a size limit.
2. Checks the zip's SHA-256, then every entry of the zip (only files and folders under `modsec_waf/`, no links, no
   absolute paths or `..`) and the version inside it.
3. Backs up the plugin folder, `config.json`, `conf/`, `state/`, the event database, the Apache include and the cron
   file to `/www/server/modsec_waf/backups/<time>-<old version>/` (root only; failed runs keep their backups until an update succeeds, then the last two are kept;
   `RESTORE.txt` there lists the commands to go back), copies the new files into the plugin folder and runs
   `install.sh install`. Within a minute the configuration is applied again (Apache is reloaded), and the engine is
   updated if the new release pins newer versions.

It is refused while an engine build or another update runs, and waits for other changes to finish. If a step before
the copy fails, nothing has changed. If `install.sh` fails after the copy, the result says so with the backup to
restore from; there is no automatic rollback. Reload the plugin page after an update.

The `.sha256` file comes from the same release as the zip: it detects a damaged download, not a tampered release -
the same trust as downloading the zip yourself.

## Limitations

- **Nginx is not supported yet.**
- **Behind Cloudflare or another proxy/CDN** the WAF sees the proxy's IP, so IP lists, access rules, country rules and
  rate limits act on the proxy, not the visitor. Do not use those features behind a CDN yet; real-client-IP support is
  planned.
- Request bodies of blocked requests are stored in the log database, which can include form data such as passwords.
  Masking of sensitive fields is planned. Restrict access to the panel accordingly.
- ModSecurity and the OWASP CRS are installed in the versions this release was tested with and checked against pinned
  SHA-256 checksums (`modsec_waf/lib/versions.sh`); "latest" is an explicit opt-in (`MODSEC_VERSION=latest` /
  `CRS_VERSION=latest`). The country database and the VPN/datacenter lists are downloaded without signature
  verification (their sources publish none); they are only lists of IP ranges and are size-checked. Every entry is
  checked as well: only plain IP / CIDR text is accepted; ranges in special-purpose address space (the IANA registries:
  loopback, private networks, link-local, documentation, multicast, ...; and 6to4, Teredo, NAT64) and implausibly
  wide ranges (shorter than /8 for IPv4 or /16 for IPv6; /16 and /32 for the crawler and iCloud Private Relay
  exemption lists; /6 and /12 in the country database) are dropped and logged, and a list whose entries merge into
  such a wide range is refused (the list in use is kept). Country rows that touch special address space keep the rest
  of their range.

## Tested platforms

| OS | aaPanel | Apache | Result |
|---|---|---|---|
| Ubuntu 24.04 | 8.0.8 | 2.4.71 (App Store, prebuilt) | ✅ incl. upgrades and automatic recovery after an Apache reinstall |
| Debian 12 | 8.0.8 | 2.4.71 (App Store, prebuilt) | ✅ install, build, blocking, rate limiting, uninstall |
| AlmaLinux 9 | 8.0.8 | 2.4.71 (App Store, compiled from source) | ✅ install (build enables CRB for yajl itself), blocking, rate limiting, uninstall |

Every change also runs in CI: linters (ruff, mypy, shellcheck, a headless UI smoke test), unit tests on Python 3.8 and
3.12, and an end-to-end test on a real Apache with live attacks — twice: with Ubuntu 24.04's ModSecurity package and
with the pinned ModSecurity built by the plugin's own build script — covering blocking, monitor mode, exclusions, IP
lists, access rules, country rules (global and per site), per-site thresholds, rate limiting, body limits, path and
Host-header evasion attempts and log labels.

## Development

```
modsec_waf/                 the plugin (what goes into the zip)
  modsec_waf_main.py        panel-facing methods (/plugin?action=a&name=modsec_waf&s=<method>)
  openwaf/                  config, generator (pure), ids (rule-id ranges), rules, countries, engine, collector,
                            stats, watchdog, geo, anon, validate, util, paths, panel (the only aaPanel import)
  lib/                      build script and cron entry points
  index.html, static/js/    the UI (jQuery + layer from aaPanel)
tests/                      pytest; fixtures are real audit-log events with documentation IPs
tools/package.sh            build the importable zip
tools/ci/e2e.sh             end-to-end test on real Apache + ModSecurity (used by CI; E2E_ENGINE=debian|pinned)
tools/ui-smoke/             headless UI smoke test (jsdom, canned API answers, every page and dialog)
tools/deploy-dev.sh         copy the plugin to a test panel (DEV_HOST=root@host)
tools/ui-harness/           render the UI against a test panel's API without logging in
tools/demo_data.py          fill a test box with demo events (screenshots)
```

```
python3 -m pip install pytest ruff==0.17.6 mypy==1.14.1
python3 -m pytest -q                       # unit tests (settings in pyproject.toml)
ruff check . && ruff format --check . && mypy
shellcheck -x modsec_waf/install.sh modsec_waf/lib/*.sh tools/*.sh tools/ci/*.sh
(cd tools/ui-smoke && npm ci && TZ=UTC node run.js out)   # headless UI smoke test
```

Contributions are welcome — please open an issue first for larger changes, and run the tests before sending a pull
request. Security issues: see [SECURITY.md](SECURITY.md). Changes per version: [CHANGELOG.md](CHANGELOG.md).

## License and credits

OpenWAF for aaPanel is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

It is an independent project, not affiliated with aaPanel, OWASP, Trustwave, DB-IP or any of the data providers below.

### Data sources & credits

OpenWAF is built on the work of these projects. Thank you!

| Used for | Project | License |
|---|---|---|
| WAF engine | [ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | Apache-2.0 |
| Attack rules | [OWASP Core Rule Set](https://coreruleset.org) ([GitHub](https://github.com/coreruleset/coreruleset)) | Apache-2.0 |
| Country database (default) | [ip-location-db](https://github.com/sapics/ip-location-db) *user-country* by sapics | PDDL (public domain) |
| Country database (optional) | [IP Geolocation by DB-IP](https://db-ip.com) — [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite) | CC BY 4.0 |
| VPN and datacenter lists | [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) by [X4B](https://www.x4b.net) | MIT |
| Tor exit nodes | [Tor Project](https://www.torproject.org) — [bulk exit list](https://check.torproject.org/torbulkexitlist) | published by the Tor Project |
| Google crawler allowance | [Googlebot IP ranges](https://developers.google.com/search/apis/ipranges/googlebot.json) ([how Google verifies crawlers](https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot)) | published by Google |
| Bing crawler allowance | [Bingbot IP ranges](https://www.bing.com/toolbox/bingbot.json) | published by Microsoft |
| iCloud Private Relay allowance | [Apple iCloud Private Relay egress ranges](https://mask-api.icloud.com/egress-ip-ranges.csv) ([Apple: prepare your network for Private Relay](https://developer.apple.com/support/prepare-your-network-for-icloud-private-relay)) | published by Apple |

The data is downloaded by each server at runtime and is not part of this repository.
