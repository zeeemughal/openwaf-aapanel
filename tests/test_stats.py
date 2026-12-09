# SPDX-License-Identifier: Apache-2.0
import time

from openwaf import collector, config, stats


def _seed(db):
    now = int(time.time())
    rows = [
        ("a1", now - 60, "waftest.example.org", "203.0.113.7", "blocked", "SQL injection"),
        ("a2", now - 50, "www.waftest.example.org", "203.0.113.7", "server", "Scanner"),
        ("a3", now - 40, "second.example.org", "198.51.100.9", "monitored", "XSS"),
        ("a4", now - 30, "second.example.org", "198.51.100.9", "counted", "Rate limit"),
        ("a5", now - 3 * 86400, "waftest.example.org", "203.0.113.8", "blocked", "XSS"),
    ]
    db.executemany(
        "INSERT INTO events(uid, ts, site, ip, action, category, rule_id, rule_msg, rule_ids) VALUES (?,?,?,?,?,?,'1','m','1')",
        rows,
    )
    db.commit()


def test_overview_totals_and_site_filter(tmp_path, sites, monkeypatch):
    path = str(tmp_path / "w.db")
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    _seed(collector.open_db())
    cfg = config.merge({"sites": {"second.example.org": {"mode": "detect"}}, "mode": "block"})
    all_ = stats.overview({"range": "24h"}, cfg, sites)
    assert all_["totals"]["blocked"] == 2 and all_["totals"]["blocked_server"] == 1
    assert all_["totals"]["monitored"] == 1 and all_["totals"]["counted"] == 1 and all_["monitor_in_use"]
    one = stats.overview({"range": "24h", "site_name": "waftest.example.org"}, cfg, sites)
    assert one["totals"]["blocked"] == 2 and one["totals"]["monitored"] == 0  # www. domain included
    assert one["monitor_in_use"] is False
    week = stats.overview({"range": "7d"}, cfg, sites)
    assert week["totals"]["blocked"] == 3


def test_log_filters(tmp_path, sites, monkeypatch):
    path = str(tmp_path / "w.db")
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    _seed(collector.open_db())
    assert stats.logs({"range": "24h"}, sites)["count"] == 4
    assert stats.logs({"range": "24h", "log_action": "server"}, sites)["count"] == 1
    assert stats.logs({"range": "24h", "site_name": "waftest.example.org"}, sites)["count"] == 2
    assert stats.logs({"range": "24h", "ip": "198.51.100.9", "log_action": "all"}, sites)["count"] == 2


def test_csv_export_neutralises_formulas(tmp_path, sites, monkeypatch):
    path = str(tmp_path / "w.db")
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    db = collector.open_db()
    db.execute(
        "INSERT INTO events(uid, ts, site, ip, action, uri, rule_ids) VALUES ('f', ?, 'a.org', '203.0.113.1', 'blocked', "
        "'=HYPERLINK(\"http://evil\")', '1')",
        (int(time.time()),),
    )
    db.commit()
    out = stats.export_csv({"range": "24h"}, sites)
    assert "'=HYPERLINK" in out


def test_recently_limited(tmp_path, sites, monkeypatch):
    path = str(tmp_path / "w.db")
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    now = int(time.time())
    db = collector.open_db()
    msg = "Rate limit exceeded [Login]: more than 20 requests in 300 s"
    db.executemany(
        "INSERT INTO events(uid, ts, ip, country, action, category, rule_msg) VALUES (?,?,?,?,?,?,?)",
        [
            ("r1", now - 100, "203.0.113.7", "GB", "blocked", "Rate limit", msg),
            ("r2", now - 50, "203.0.113.7", "GB", "blocked", "Rate limit", msg),
            ("r3", now - 5000, "203.0.113.8", "", "blocked", "Rate limit", msg),  # outside the horizon
            ("x1", now - 10, "203.0.113.9", "", "blocked", "SQL injection", "x"),
        ],
    )
    db.commit()
    rules = [{"name": "Login", "window": 300, "penalty": 900}]
    out = stats.recently_limited(rules, now)
    assert len(out) == 1
    r = out[0]
    assert (r["ip"], r["rule"], r["episodes"], r["until"], r["active"]) == ("203.0.113.7", "Login", 2, now - 50 + 900, True)
    assert stats.site_counts_24h(now) == {None: {"blocked": 4}}
