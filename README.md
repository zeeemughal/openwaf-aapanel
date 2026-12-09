# OpenWAF for aaPanel

A free web application firewall plugin for [aaPanel](https://www.aapanel.com/) (Apache), built on
[ModSecurity 2](https://github.com/owasp-modsecurity/ModSecurity) and the
[OWASP Core Rule Set](https://coreruleset.org/).

> **Status: early beta.** Tested on aaPanel 8.0.8 / Ubuntu 24.04 / Apache 2.4. Nginx is not supported yet.
> A license, full documentation and security hardening are being added — do not use in production yet.

## Features

- Builds ModSecurity 2 for aaPanel's Apache and installs OWASP CRS 4
- Protection / Monitor / Off per site, paranoia levels, rule categories
- Dashboard (per site), attack logs with full request details, CSV export
- One-click false-positive exclusions (rule / field / URL / site)
- IP allow and block lists, country allow or block (DB-IP Lite), URL allowlist
- AWS-WAF-style rate limiting rules (block while over the limit, optional ban, Count mode)
- Custom rules, every change tested with `httpd -t` and rolled back on failure

## Install (testing only)

Build the package with `tools/package.sh`, then in aaPanel open
**App Store → Third-party apps → Import plugin** and upload `dist/modsec_waf-<version>.zip`.

## Credits

ModSecurity (Apache-2.0), OWASP Core Rule Set (Apache-2.0),
[IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0).
