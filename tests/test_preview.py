# SPDX-License-Identifier: Apache-2.0
"""Preview before switching to Block (openwaf/preview.py): access-log parsing, the rule order it mirrors, warnings."""

import os
import time

import pytest

from openwaf import anon, collector, config, paths, preview

NOW = int(time.mktime((2026, 12, 15, 12, 0, 0, 0, 0, -1)))
CC = {"192.0.2.10": "GB", "198.51.100.20": "FR", "203.0.113.30": "CN", "203.0.113.40": "", "10.0.0.5": "LAN"}


def apache_time(ts):
    return time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(ts))


def line(ts, ip, req, status, combined=True):
    s = f'{ip} - - [{apache_time(ts)}] "{req}" {status} 123'
    return s + ' "-" "Mozilla/5.0"' if combined else s


@pytest.fixture
def env(tmp_path, monkeypatch):
    logs = tmp_path / "wwwlogs"
    vhost = tmp_path / "vhost"
    anon_dir = tmp_path / "anon"
    for d in (logs, vhost, anon_dir):
        d.mkdir()
    monkeypatch.setattr(paths, "WWWLOGS", str(logs))
    monkeypatch.setattr(paths, "VHOST_DIR", str(vhost))
    monkeypatch.setattr(paths, "ANON_DIR", str(anon_dir))
    (vhost / "waftest.example.org.conf").write_text(
        f'<VirtualHost *:80>\n    CustomLog "{logs}/waftest-custom.log" combined\n</VirtualHost>\n'
    )
    (anon_dir / "vpn.txt").write_text("192.0.2.0/24\n")
    (anon_dir / "datacenter.txt").write_text("192.0.2.0/24\n198.51.100.0/24\n")
    (anon_dir / "tor.txt").write_text("203.0.113.30\n")
    (anon_dir / "crawlers.txt").write_text("198.51.100.99\n")
    preview._list_cache.clear()
    return {"logs": logs, "vhost": vhost}


def write_logs(env, site_lines, default_lines=()):
    (env["logs"] / "waftest-custom.log").write_text("\n".join(site_lines) + "\n")
    (env["logs"] / "access_log").write_text("\n".join(default_lines) + ("\n" if default_lines else ""))


def staff_and_scanner(day=86400):
    out = []
    t = NOW - 2 * day
    for i in range(12):  # a staff member on a VPN, normal app traffic
        out.append(line(t + i * 60, "192.0.2.10", f"GET /app/page{i % 4}.php HTTP/1.1", 200))
    out.append(line(t + 900, "192.0.2.10", "POST /wp-login.php HTTP/1.1", 302))
    for i in range(6):  # a datacenter scanner
        out.append(line(t + i, "198.51.100.20", f"GET /.env{i} HTTP/1.1", 404))
    out.append(line(t + 50, "198.51.100.20", "GET /.well-known/acme-challenge/tok HTTP/1.1", 200))
    out.append(line(t + 51, "198.51.100.20", "GET /.well-known/acme-challenge/tok?x HTTP/1.1", 200))
    out.append(line(NOW - 40 * day, "192.0.2.10", "GET /old HTTP/1.1", 200))  # outside the window
    out.append("garbage line")
    return out


def test_site_logs_from_vhost_and_fallback(env, sites):
    got = dict(preview.site_logs(sites))
    assert got["waftest.example.org"].endswith("waftest-custom.log")
    assert got["second.example.org"] == os.path.join(str(env["logs"]), "second.example.org-access_log")
    assert got[""] == os.path.join(str(env["logs"]), "access_log")


def test_read_log_window_and_cap(env):
    write_logs(env, staff_and_scanner())
    rows, info = preview.read_log(str(env["logs"] / "waftest-custom.log"), NOW - 7 * 86400, NOW)
    assert len(rows) == 21 and info["lines"] == 21 and not info["truncated"]
    assert rows[0][1:] == ("192.0.2.10", "GET", "/app/page0.php", 200)
    assert info["first"] == NOW - 40 * 86400  # what the file covers (the old line), not what was counted
    rows, info = preview.read_log(str(env["logs"] / "waftest-custom.log"), NOW - 7 * 86400, NOW, cap=600)
    assert info["truncated"] and 0 < len(rows) < 21 and info["bytes"] == 600
    rows, info = preview.read_log(str(env["logs"] / "missing"), 0, NOW)
    assert rows == [] and info["error"] == "no log file"


def test_read_log_refuses_symlinks(env, tmp_path):
    secret = tmp_path / "secret"
    secret.write_text(line(NOW - 60, "192.0.2.1", "GET / HTTP/1.1", 200) + "\n")
    os.symlink(str(secret), str(env["logs"] / "link.log"))
    rows, info = preview.read_log(str(env["logs"] / "link.log"), 0, NOW)
    assert rows == [] and info["error"].startswith("not readable")


def test_total_read_budget(env, sites):
    write_logs(env, staff_and_scanner(), [line(NOW - 100, "192.0.2.50", "GET /.env HTTP/1.1", 404, combined=False)])
    logs = preview.Logs.read(sites, NOW - 7 * 86400, NOW, budget=800)
    by_site = {s["site"]: s for s in logs.sources}
    assert by_site["waftest.example.org"]["truncated"]  # second.example.org has no log; the budget runs out here
    assert by_site["(default vhost: bare IP / other hosts)"]["error"] == "not read (size budget)"


def test_ip_ranges():
    r = preview.IpRanges(["10.0.0.0/8", "192.0.2.7", "2001:db8::/32", "bogus", "10.1.0.0/16"])
    assert "10.200.1.1" in r and "192.0.2.7" in r and "2001:db8::1" in r
    assert "192.0.2.8" not in r and "11.0.0.0" not in r and "2001:db9::" not in r and "x" not in r


def test_anon_preview_counts_new_blocks_and_warns(env, sites):
    write_logs(env, staff_and_scanner())
    cfg = config.merge({"anon": {"categories": {"tor": "off", "vpn": "monitor", "datacenter": "off"}}})
    prop = dict(cfg["anon"], categories={"tor": "off", "vpn": "monitor", "datacenter": "block"})
    r = preview.preview_lists("anon", cfg, prop, sites, 7, CC.get, now=NOW)
    # staff: 13 requests; scanner: 6 + the acme request WITH a query (the plain one is an exempt path)
    assert r["requests"] == 20 and r["ips"] == 2
    assert dict((x["key"], x["count"]) for x in r["by"]) == {"Datacenter": 20}
    kinds = {w["kind"]: w for w in r["warnings"]}
    assert [x["ip"] for x in kinds["users"]["items"]] == ["192.0.2.10"]  # the staff member, not the scanner
    assert kinds["admin"]["items"] == [{"ip": "192.0.2.10", "count": 1}]
    assert kinds["validation"]["items"] == [{"ip": "198.51.100.20", "count": 1}]  # only the one with ?x
    assert r["top_ips"][0] == {"ip": "192.0.2.10", "country": "GB", "count": 13}


def test_anon_preview_respects_allowances_and_order(env, sites):
    write_logs(env, staff_and_scanner())
    cfg = config.merge(
        {
            "anon": {"categories": {"tor": "off", "vpn": "off", "datacenter": "off"}},
            "ip_allow": [{"ip": "192.0.2.10"}],  # allow list wins over everything
            "network_exempt_paths": [],
        }
    )
    prop = dict(cfg["anon"], categories={"tor": "off", "vpn": "off", "datacenter": "block"})
    r = preview.preview_lists("anon", cfg, prop, sites, 7, CC.get, now=NOW)
    assert r["ips"] == 1 and r["requests"] == 8  # scanner incl. both acme fetches (no exempt paths now)
    assert {w["kind"] for w in r["warnings"]} == {"validation"}
    prop["exempt_sites"] = ["waftest.example.org"]
    assert preview.preview_lists("anon", cfg, prop, sites, 7, CC.get, now=NOW)["requests"] == 0
    cfg2 = config.merge({"country": {"mode": "block", "list": ["FR"]}, "network_exempt_paths": []})
    prop2 = dict(cfg2["anon"], categories={"tor": "off", "vpn": "off", "datacenter": "block"})
    r = preview.preview_lists("anon", cfg2, prop2, sites, 7, CC.get, now=NOW)
    assert [x["ip"] for x in r["top_ips"]] == ["192.0.2.10"]  # FR scanner is denied by the country rule first


def test_country_preview_allow_only(env, sites):
    write_logs(
        env,
        staff_and_scanner()
        + [line(NOW - 100, "10.0.0.5", "GET / HTTP/1.1", 200), line(NOW - 99, "203.0.113.40", "GET / HTTP/1.1", 200)],
    )
    cfg = config.merge({})
    r = preview.preview_lists("country", cfg, {"mode": "allow", "list": ["GB", "PK"]}, sites, 7, CC.get, now=NOW)
    keys = dict((x["key"], x["count"]) for x in r["by"])
    assert keys == {"Country FR": 7, "Country unknown": 1}  # LAN never, unknown addresses yes (not in an allowed list)
    r = preview.preview_lists("country", cfg, {"mode": "block", "list": ["GB"]}, sites, 7, CC.get, now=NOW)
    assert r["requests"] == 13 and r["warnings"][0]["kind"] == "users"


def test_direct_ip_preview_uses_the_default_vhost_log(env, sites):
    default = [
        line(NOW - 100, "192.0.2.50", "GET /.env HTTP/1.1", 404, combined=False),
        line(NOW - 90, "127.0.0.1", "GET /status HTTP/1.1", 200, combined=False),
        line(NOW - 80, "198.51.100.7", "GET /.well-known/acme-challenge/t HTTP/1.1", 200, combined=False),
    ]
    write_logs(env, staff_and_scanner(), default)
    cfg = config.merge({"block_direct_ip": False})
    r = preview.preview_lists("direct_ip", cfg, {}, sites, 7, CC.get, now=NOW)
    assert r["requests"] == 1 and r["top_ips"][0]["ip"] == "192.0.2.50"  # not the server itself, not the exempt path
    # with direct-IP blocking already on, bare-IP requests never reach the country / network rules
    cfg_on = config.merge({"anon": {"categories": {"tor": "off", "vpn": "off", "datacenter": "off"}}})
    prop = dict(cfg_on["anon"], categories={"tor": "off", "vpn": "off", "datacenter": "block"})
    write_logs(env, [], [line(NOW - 100, "198.51.100.20", "GET / HTTP/1.1", 403, combined=False)])
    assert preview.preview_lists("anon", cfg_on, prop, sites, 7, CC.get, now=NOW)["requests"] == 0
    # ... but a host name that is no panel site also lands in the default site's log, answered normally: counted
    write_logs(env, [], [line(NOW - 100, "198.51.100.20", "GET / HTTP/1.1", 200, combined=False)])
    assert preview.preview_lists("anon", cfg_on, prop, sites, 7, CC.get, now=NOW)["requests"] == 1
    write_logs(env, [], [line(NOW - 100, "198.51.100.20", "GET / HTTP/1.1", 403, combined=False)])
    cfg_off = config.merge({"block_direct_ip": False})
    prop_off = dict(cfg_off["anon"], categories={"tor": "off", "vpn": "off", "datacenter": "block"})
    assert preview.preview_lists("anon", cfg_off, prop_off, sites, 7, CC.get, now=NOW)["requests"] == 1


def test_crs_preview_from_monitored_events(env, sites, tmp_path):
    write_logs(env, staff_and_scanner())
    db_path = str(tmp_path / "e.db")
    db = collector.open_db(db_path)
    rows = [
        # (site, ip, uri, action, category, rule_id, hits)
        ("waftest.example.org", "192.0.2.10", "/app/compose.php", "monitored", "XSS", "941100", 1),
        ("waftest.example.org", "192.0.2.10", "/app/compose.php", "monitored", "XSS", "941100", 1),
        ("second.example.org", "203.0.113.30", "/x", "monitored", "SQL injection", "942100", 1),
        ("waftest.example.org", "203.0.113.30", "/y", "monitored", "VPN", "4107052", 1),  # plugin rule: no change
        ("waftest.example.org", "203.0.113.30", "/z", "blocked", "XSS", "941100", 1),  # already blocked
    ]
    for i, (site, ip, uri, act, cat, rid, hits) in enumerate(rows):
        db.execute(
            "INSERT INTO events(uid, ts, site, ip, method, uri, status, action, category, rule_id, hits) VALUES "
            "(?,?,?,?,?,?,?,?,?,?,?)",
            (f"e{i}", NOW - 3600, site, ip, "POST", uri, 200, act, cat, rid, hits),
        )
    db.commit()
    cfg = config.merge({"sites": {"second.example.org": {"mode": "detect"}}})
    g = preview.preview_crs(cfg, sites, "", 7, CC.get, now=NOW, db_path=db_path)
    assert g["requests"] == 2 and g["by"] == [{"key": "XSS (941100)", "count": 2}]  # second.example.org has its own mode
    assert g["warnings"][0]["kind"] == "users"  # 13 successful requests in the access log minus the 2 let through
    one = preview.preview_crs(cfg, sites, "second.example.org", 7, CC.get, now=NOW, db_path=db_path)
    assert one["requests"] == 1 and one["top_ips"][0]["ip"] == "203.0.113.30"


def test_panel_preview_block(env, monkeypatch, tmp_path, sites):
    import importlib

    import openwaf
    from openwaf import geo, panel

    PKG = os.path.dirname(openwaf.__file__)
    openwaf._loaded_stamp = max(os.path.getmtime(os.path.join(PKG, f)) for f in os.listdir(PKG) if f.endswith(".py"))
    mod = importlib.import_module("modsec_waf_main")
    for k in ("CONFIG_FILE", "STATE_DIR", "LOCK_FILE", "LOG_DIR"):
        monkeypatch.setattr(paths, k, str(tmp_path / k.lower()))
    monkeypatch.setattr(paths, "DB_FILE", str(tmp_path / "db/waf.db"))
    monkeypatch.setattr(paths, "AUDIT_LOG", str(tmp_path / "none.log"))
    monkeypatch.setattr(panel, "sites", lambda: sites)
    monkeypatch.setattr(geo, "lookup", lambda ip: CC.get(ip, ""))
    write_logs(env, staff_and_scanner())
    m = mod.modsec_waf_main()
    assert m.preview_block({"kind": "nope"})["msg"] == "Unknown preview"
    assert m.preview_block({"kind": "crs", "site_name": "x.org"})["msg"] == "Unknown site"
    assert m.preview_block({"kind": "anon", "cat_datacenter": "weird"})["status"] is False
    r = m.preview_block({"kind": "country", "mode": "block", "codes": "gb, xx1", "days": "99"})
    assert r["status"] and r["days"] == 30 and r["kind"] == "country"
    r = m.preview_block({"kind": "anon", "cat_datacenter": "block", "anon_paths": "/app/", "days": "30"})
    assert r["status"] and r["requests"] == 12  # only the /app/ requests of the staff IP (path scope)
    assert anon.CATEGORIES == ("tor", "vpn", "datacenter")


def test_preview_memory_is_bounded(env, sites, monkeypatch):
    """An attacker can fill a log with unique paths: only MAX_SHAPES entries are kept, the rest is reported."""
    monkeypatch.setattr(preview.Logs, "MAX_SHAPES", 50)
    monkeypatch.setattr(preview.Logs, "MAX_IPS", 3)
    write_logs(
        env,
        [
            line(NOW - 3600 + i, "192.0.2.10" if i % 2 else f"198.51.100.{i % 250}", f"GET /x{i} HTTP/1.1", 404)
            for i in range(400)
        ],
    )
    logs = preview.Logs.read(sites, NOW - 86400, NOW)
    assert logs.n_shapes == 50 and logs.dropped == 350 and len(logs.traffic) == 3
    cfg = config.merge({})
    prop = dict(cfg["anon"], categories={"tor": "off", "vpn": "off", "datacenter": "block"})
    r = preview.preview_lists("anon", cfg, prop, sites, 1, CC.get, now=NOW, logs=logs)
    assert any("not evaluated" in n for n in r["notes"])


def test_one_preview_at_a_time(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path))
    with preview.single_flight(), pytest.raises(preview.Busy), preview.single_flight():
        pass
    with preview.single_flight():  # released
        pass


def test_direct_ip_preview_follows_the_rule_order(env, sites):
    """Direct-IP blocking runs before the URL allowlist: an allowlisted path is still counted."""
    write_logs(env, [], [line(NOW - 100, "192.0.2.50", "GET /healthz HTTP/1.1", 200, combined=False)])
    cfg = config.merge({"block_direct_ip": False, "url_allow": [{"url": "/healthz", "match": "prefix", "site": ""}]})
    assert preview.preview_lists("direct_ip", cfg, {}, sites, 7, CC.get, now=NOW)["requests"] == 1
    cfg["ip_allow"] = [{"ip": "192.0.2.50"}]  # the allow list runs before it
    assert preview.preview_lists("direct_ip", cfg, {}, sites, 7, CC.get, now=NOW)["requests"] == 0
