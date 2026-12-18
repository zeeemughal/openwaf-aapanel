#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""CI: render a configuration with every feature enabled into /www/server/modsec_waf/conf (Debian Apache layout)."""

import os
import subprocess
import sys

os.environ.setdefault("OPENWAF_NO_PANEL", "1")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "modsec_waf"))

from openwaf import config, engine, generator, paths  # noqa: E402

SITES = {
    "site-a.test": {"id": 1, "domains": ["site-a.test", "www.site-a.test"]},
    "site-b.test": {"id": 2, "domains": ["site-b.test"]},
    "site-c.test": {"id": 3, "domains": ["site-c.test"]},
    "site-d.test": {"id": 4, "domains": ["site-d.test"]},
    "site-fc.test": {"id": 5, "domains": ["site-fc.test"]},  # front controller, Monitor: only plugin rules deny
}


def scenario():
    cfg = config.defaults()
    cfg.update(
        {
            "enabled": True,
            "mode": "block",
            "ip_allow": [{"ip": "127.0.0.3"}],
            "ip_block": [{"ip": "127.0.0.2"}],
            "url_allow": [{"id": "u1", "url": "/healthz", "match": "prefix", "site": ""}],
            "exclusions": [
                {
                    "id": "x1",
                    "rules": ["tag:attack-sqli"],
                    "target": "ARGS:q",
                    "url": "/excl",
                    "match": "exact",
                    "site": "site-a.test",
                }
            ],
            "sites": {
                "site-b.test": {"mode": "detect"},
                "site-c.test": {"mode": "off"},
                "site-d.test": {"mode": "block", "inbound_threshold": 25},
                "site-fc.test": {"mode": "detect"},
            },
            # fake anonymous-network lists from tools/ci/e2e.sh (127.0.0.10 tor, .11 vpn, .12/.13 datacenter, .13 crawler)
            "anon": {
                "categories": {"tor": "block", "vpn": "block", "datacenter": "monitor"},
                "allow_crawlers": True,
                "allow_relay": True,
                "paths": [],
                "exempt_sites": [],
                "status": 403,
            },
            "access_rules": [
                {
                    "id": "a1",
                    "name": "API lock",
                    "enabled": True,
                    "site": "site-a.test",
                    "path": "/api/",
                    "match": "prefix",
                    "ips": ["127.0.0.6"],
                    "action": "only",
                    "status": 403,
                },
                {
                    "id": "a2",
                    "name": "Block on off site",
                    "enabled": True,
                    "site": "site-c.test",
                    "path": "",
                    "match": "",
                    "ips": ["127.0.0.7"],
                    "action": "block",
                    "status": 403,
                },
                {
                    "id": "a4",
                    "name": "Admin lock",
                    "enabled": True,
                    "site": "",
                    "path": "/wp-admin/",
                    "match": "prefix",
                    "ips": ["127.0.0.6"],
                    "action": "only",
                    "status": 403,
                },
                # the exempt paths must not skip access rules: 127.0.0.14 is blocked on site-a, also on /.well-known/
                {
                    "id": "a5",
                    "name": "Block on exempt path",
                    "enabled": True,
                    "site": "site-a.test",
                    "path": "",
                    "match": "",
                    "ips": ["127.0.0.14"],
                    "action": "block",
                    "status": 403,
                },
                {
                    "id": "a3",
                    "name": "Trust partner",
                    "enabled": True,
                    "site": "site-a.test",
                    "path": "",
                    "match": "",
                    "ips": ["127.0.0.8"],
                    "action": "trust",
                    "status": 403,
                },
            ],
            # fake country codes from tools/ci/e2e.sh: XA = 127.0.0.4, XB = 127.0.0.5
            "country": {"mode": "block", "list": ["XA"]},
            "network_exempt_paths": ["/.well-known/", "/hook"],
            # list denials as one row per IP + rule + site per hour (1.7, opt-in): checked by the collector step
            "log_summarize": True,
            "country_sites": {"site-b.test": {"setting": "changes", "base_mode": "block", "add": ["XB"], "remove": ["XA"]}},
            "rate_rules": [
                {
                    "id": "ci1",
                    "name": "CI limit",
                    "enabled": True,
                    "site": "",
                    "path": "/rl/",
                    "match": "prefix",
                    "methods": [],
                    "count_static": True,
                    "limit": 10,
                    "window": 60,
                    "action": "block",
                    "penalty": 0,
                    "status": 429,
                },
                # count_static off: /wp-login.php/x.css (PATH_INFO) must still count; real static files must not
                {
                    "id": "ci2",
                    "name": "CI login",
                    "enabled": True,
                    "site": "",
                    "path": "/wp-login.php",
                    "match": "prefix",
                    "methods": ["POST"],
                    "count_static": False,
                    "limit": 10,
                    "window": 60,
                    "action": "block",
                    "penalty": 0,
                    "status": 429,
                },
                # ... nor rate limits
                {
                    "id": "ci4",
                    "name": "CI exempt path",
                    "enabled": True,
                    "site": "",
                    "path": "/.well-known/rl/",
                    "match": "prefix",
                    "methods": [],
                    "count_static": True,
                    "limit": 10,
                    "window": 60,
                    "action": "block",
                    "penalty": 0,
                    "status": 429,
                },
                {
                    "id": "ci3",
                    "name": "CI shop",
                    "enabled": True,
                    "site": "",
                    "path": "/shop/",
                    "match": "prefix",
                    "methods": [],
                    "count_static": False,
                    "limit": 10,
                    "window": 60,
                    "action": "block",
                    "penalty": 0,
                    "status": 429,
                },
            ]
            # the most rules that can be enabled, all matching one path: every client record must still be stored
            + [
                {
                    "id": f"many{i}",
                    "name": f"CI many {i}",
                    "enabled": True,
                    "site": "",
                    "path": "/rlmany/",
                    "match": "prefix",
                    "methods": [],
                    "count_static": True,
                    "limit": 10,
                    "window": 600,
                    "action": "count" if i < 25 else "block",
                    "penalty": 0 if i < 25 else 86400 * 30,
                    "status": 429,
                }
                for i in range(26)
            ],
        }
    )
    return cfg


def modsec_version():
    try:  # ModSecurity built by lib/build_modsec.sh (E2E_ENGINE=pinned)
        with open(os.path.join(paths.STATE_DIR, "modsec_version")) as f:
            return f.read().strip()
    except OSError:  # the distribution's package
        return (
            subprocess.run("dpkg-query -W -f='${Version}' libapache2-mod-security2", shell=True, stdout=subprocess.PIPE)
            .stdout.decode()
            .split("-")[0]
        )


def main():
    write(scenario())


def write(cfg, modsec=None):
    """Save the settings and write the generated configuration (also used by e2e.sh after adding an exclusion)."""
    config.save(cfg)
    modsec = modsec or modsec_version()
    ctx = engine.context()
    ctx["modsec_version"] = modsec
    files = generator.generate(cfg, SITES, ctx)
    os.makedirs(paths.CONF_DIR, exist_ok=True)
    for name, text in files.items():
        with open(os.path.join(paths.CONF_DIR, name), "w") as f:
            f.write(text)
    engine.write_json(paths.MODES_FILE, generator.site_modes(cfg, SITES))
    print(f"rendered {len(files)} files for ModSecurity {modsec}")


if __name__ == "__main__":
    main()
