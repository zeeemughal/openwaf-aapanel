# SPDX-License-Identifier: Apache-2.0
"""1.7 event fields: category when a list rule and an attack match together, network tags, matched field (target),
WAF time, summarised list denials and the schema 4 migration / backfill."""

import json
import sqlite3
import zlib

import pytest

from openwaf import collector, config, stats

MODES = {"_modes": {"global": "detect", "hosts": {}}, "inbound_threshold": 5, "outbound_threshold": 4}


def msg(rid, text='Pattern match "x" at ARGS:msg.', tags=(), severity="CRITICAL", data="", msgtxt="m"):
    t = "".join(f' [tag "{x}"]' for x in tags)
    d = f' [data "{data}"]' if data else ""
    return f'Warning. {text} [file "/x/rules.conf"] [line "1"] [id "{rid}"] [msg "{msgtxt}"]{d} [severity "{severity}"]{t}'


def entry(
    messages,
    uid="u1",
    ip="203.0.113.5",
    host="a.example.org",
    status=200,
    intercepted=False,
    stopwatch=None,
    time_="09/Dec/2026:13:29:10.688653 +0000",
    uri="/compose.php",
):
    ad = {"messages": messages, "action": {"intercepted": intercepted}}
    if stopwatch is not None:
        ad["stopwatch"] = stopwatch
    return {
        "transaction": {"transaction_id": uid, "time": time_, "remote_address": ip},
        "request": {"request_line": f"POST {uri} HTTP/1.1", "headers": {"Host": host}},
        "response": {"status": status},
        "audit_data": ad,
    }


VPN = msg("4107052", "Matched IP.", tags=("modsec_waf", "modsec_waf/anon-vpn"), msgtxt="Anonymous network: VPN network")
XSS1 = msg(
    "941100",
    "detected XSS using libinjection.",
    tags=("attack-xss",),
    data="Matched Data: XSS data found within ARGS:body_html: <script>alert(1)</script>",
)
XSS2 = msg(
    "941160",
    'Pattern match "(?i)<script" at ARGS:body_html.',
    tags=("attack-xss",),
    data="Matched Data: <script found within ARGS:body_html: <script>",
)


def test_attack_wins_over_a_monitor_list_rule():
    """Monitor mode, VPN = monitor and an XSS over the threshold: the event is the attack, VPN is a tag."""
    e = entry([VPN, XSS1, XSS2])
    c = collector.classify(e, MODES)
    assert (c.action, c.category) == ("monitored", "XSS") and c.rule_id.startswith("941")
    x = collector.extras(e, c.rule_id)
    assert x.network == "VPN" and x.target == "ARGS:body_html"
    assert x.rule_targets == "941100=ARGS:body_html,941160=ARGS:body_html"


def test_low_score_attack_does_not_relabel_the_list_event():
    """A single WARNING (3 points) stays below the threshold: the VPN event keeps its category."""
    e = entry(
        [VPN, msg("920350", 'Pattern match "^[\\d.:]+$" at REQUEST_HEADERS:Host.', severity="WARNING", tags=("attack-protocol",))]
    )
    c = collector.classify(e, MODES)
    assert c.category == "VPN" and c.rule_id == "4107052"
    assert collector.extras(e, c.rule_id).network == "VPN"


def test_plugin_deny_keeps_its_category():
    deny = msg("4105900", "Matched IP.", tags=("modsec_waf", "modsec_waf/country"), msgtxt="Country blocked (global rule)")
    e = entry([deny.replace("Warning.", "Access denied with code 403 (phase 1).")], status=403, intercepted=True)
    c = collector.classify(e, MODES)
    assert (c.action, c.category, c.rule_id) == ("blocked", "Country block", "4105900")
    assert collector.extras(e, c.rule_id).network == "Country block"


@pytest.mark.parametrize(
    "text,data,want",
    [
        ('Pattern match "x" at ARGS:body_html.', "", "ARGS:body_html"),
        ('Pattern match "x" at ARGS:json.user.name.', "", "ARGS:json.user.name"),
        ('Pattern match "x" at ARGS:user[name].', "", "ARGS:user[name]"),
        ('Matched phrase "nikto" at REQUEST_HEADERS:User-Agent.', "", "REQUEST_HEADERS:User-Agent"),
        ("Found 2 byte(s) in ARGS:q outside range: 1-255.", "", "ARGS:q"),
        ("detected SQLi using libinjection.", "Matched Data: s&1c found within ARGS:id: 1 union", "ARGS:id"),
        # names that cannot go into a rule are never stored
        ('Pattern match "x" at ARGS:a b.', "", ""),
        ('Pattern match "x" at ARGS:/./.', "", ""),
        ('Pattern match "x" at ARGS:a,b.', "", ""),
        ('Pattern match "x" at ARGS:a;b.', "", ""),
        ('Pattern match "x" at ARGS:a\\"b.', "", ""),
        ('Pattern match "x" at ARGS.', "", ""),  # a whole collection: not a field
        ('Pattern match "x" at XML:/*.', "", ""),
        ('Pattern match "x" at TX:0.', "", ""),
        # ModSecurity named a field that is not plain: the logdata (partly attacker text) is not used instead
        ('Pattern match "x" at ARGS:a b.', "Matched Data: x found within ARGS:evil: v", ""),
        # libinjection: only the first "found within" counts - the value cannot smuggle another field name in
        ("detected XSS using libinjection.", "Matched Data: XSS data found within ARGS:a b: found within ARGS:evil: x", ""),
    ],
)
def test_message_target(text, data, want):
    assert collector.message_target(msg("941160", text, data=data)) == want


def test_waf_time_from_stopwatch():
    assert collector.waf_time(entry([], stopwatch={"p1": 66, "p2": 1200, "p3": 0, "p4": 5, "p5": 18, "sr": 9, "gc": 1})) == 1289
    assert collector.waf_time(entry([])) is None
    assert collector.waf_time(entry([], stopwatch={"sr": 3})) is None
    assert collector.waf_time(entry([], stopwatch={"p1": "x", "p2": True, "p3": -1, "p4": 7})) == 7


def _db(tmp_path):
    return collector.open_db(str(tmp_path / "waf.db"))


def test_store_writes_the_new_fields_without_matched_values(tmp_path):
    db = _db(tmp_path)
    assert collector.store(db, entry([VPN, XSS1, XSS2], stopwatch={"p1": 100, "p2": 2400}), MODES, lambda ip: "GB")
    row = db.execute("SELECT category, network, target, rule_targets, waf_us, hits FROM events").fetchone()
    assert row == ("XSS", "VPN", "ARGS:body_html", "941100=ARGS:body_html,941160=ARGS:body_html", 2500, 1)


def _deny(uid, ts, ip="192.0.2.9", rid="4100123", tag="direct-ip", host="203.0.113.1"):
    m = msg(rid, "Pattern match.", tags=("modsec_waf", "modsec_waf/" + tag), msgtxt="denied")
    return entry(
        [m.replace("Warning.", "Access denied with code 403 (phase 1).")],
        uid=uid,
        ip=ip,
        host=host,
        status=403,
        intercepted=True,
        time_=ts,
    )


def test_summarise_list_denials_is_opt_in_and_counts_everything(tmp_path, monkeypatch, sites):
    times = [f"09/Dec/2026:13:{m:02d}:00 +0000" for m in (1, 2, 3)] + ["09/Dec/2026:14:05:00 +0000"]
    entries = [_deny(f"d{i}", t) for i, t in enumerate(times)]
    entries.append(_deny("c1", times[0], rid="4105900", tag="country", host="waftest.example.org"))
    entries.append(entry([XSS2, XSS1], uid="x1", status=403, intercepted=True, time_=times[1]))
    results = {}
    for on in (False, True):
        path = str(tmp_path / f"w{on}.db")
        db = collector.open_db(path)
        cfg = dict(MODES, log_summarize=on)
        for e in entries:
            assert collector.store(db, e, cfg, lambda ip: "US")
        db.commit()
        rows = db.execute("SELECT COUNT(*), SUM(hits) FROM events").fetchone()
        monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db, _p=path: _o(_p))
        ov = stats.overview({"range": "custom", "start": "2026-12-09", "end": "2026-12-09"}, config.merge({}), sites)
        lg = stats.logs({"range": "custom", "start": "2026-12-09", "end": "2026-12-09", "log_action": "all"}, sites)
        monkeypatch.undo()
        results[on] = (rows, ov, lg)
    assert results[False][0] == (6, 6)
    assert results[True][0] == (4, 6)  # 3 direct-IP requests in one hour -> 1 row with hits=3
    off, on = results[False][1], results[True][1]
    for k in ("totals", "chart", "categories", "top_ips", "top_rules", "top_urls", "top_sites", "networks"):
        assert off[k] == on[k], k
    assert results[True][2]["count"] == 4 and results[True][2]["requests"] == 6
    summarised = [r for r in results[True][2]["data"] if r["hits"] > 1]
    assert len(summarised) == 1 and summarised[0]["hits"] == 3 and summarised[0]["last"]


def test_summarise_skips_attacks_and_monitor_matches(tmp_path):
    db = _db(tmp_path)
    cfg = dict(MODES, log_summarize=True)
    vpn_monitor = entry([VPN], uid="v1", time_="09/Dec/2026:13:01:00 +0000")
    vpn_monitor2 = entry([VPN], uid="v2", time_="09/Dec/2026:13:02:00 +0000")
    for e in (vpn_monitor, vpn_monitor2):
        collector.store(db, e, cfg, lambda ip: "")
    assert db.execute("SELECT COUNT(*), SUM(hits) FROM events").fetchone() == (2, 2)  # monitored: one row each


OLD_SCHEMA = """
CREATE TABLE events(
  id INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT UNIQUE, ts INTEGER,
  site TEXT, ip TEXT, country TEXT, method TEXT, uri TEXT, status INTEGER,
  action TEXT, category TEXT, rule_id TEXT, rule_msg TEXT, rule_ids TEXT,
  score INTEGER, ua TEXT, detail BLOB);
"""


def test_old_database_gets_the_columns_and_is_backfilled_in_batches(tmp_path, monkeypatch):
    path = str(tmp_path / "old.db")
    raw = sqlite3.connect(path)
    raw.executescript(OLD_SCHEMA)
    for i in range(7):
        e = entry([VPN, XSS1, XSS2], uid=f"o{i}")
        blob = zlib.compress(json.dumps({"request": e["request"], "audit_data": e["audit_data"]}).encode())
        raw.execute(
            "INSERT INTO events(uid, ts, site, ip, action, category, rule_id, rule_ids, detail) VALUES (?,?,?,?,?,?,?,?,?)",
            (f"o{i}", 1000 + i, "a.example.org", "203.0.113.5", "monitored", "VPN", "4107052", "4107052,941100,941160", blob),
        )
    raw.commit()
    raw.close()
    db = collector.open_db(path)  # the panel may query before the collector migrates
    assert db.execute("SELECT network, target, hits FROM events LIMIT 1").fetchone() == ("", "", 1)
    db.close()
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    monkeypatch.setattr(collector, "BACKFILL_BATCH", 3)
    st = {"schema": 3}
    for _ in range(2):
        collector._maintenance(st, dict(MODES, log_days=36500))
        assert st["schema"] == 3 and st["backfill_after"]
    collector._maintenance(st, dict(MODES, log_days=36500))  # 7th row: a short batch is the last one
    assert st["schema"] == 4 and "backfill_after" not in st and st["backfill_changed"] == 7
    rows = collector.open_db().execute("SELECT category, network, target FROM events").fetchall()
    assert set(rows) == {("XSS", "VPN", "ARGS:body_html")}


def test_backfill_keeps_the_action(tmp_path, monkeypatch):
    """The action depends on the site's mode at the time: a later switch to Protection must not turn old 'let through'
    events into 'blocked by server'. (The category uses today's thresholds: an approximation for old events.)"""
    path = str(tmp_path / "k.db")
    db = collector.open_db(path)
    collector.store(db, entry([VPN, XSS1, XSS2], uid="k1", status=403), MODES, lambda ip: "")
    db.commit()
    db.execute("UPDATE events SET category='VPN', network=''")
    db.commit()
    later = {"_modes": {"global": "block", "hosts": {}}, "inbound_threshold": 5, "outbound_threshold": 4}
    assert collector.classify(json.loads(json.dumps(entry([VPN, XSS1, XSS2], status=403))), later).action == "server"
    collector.backfill(later, 0, 10, path=path)
    assert db.execute("SELECT action, category, network FROM events").fetchone() == ("monitored", "XSS", "VPN")


def test_network_filter_and_new_installs(tmp_path, monkeypatch, sites):
    path = str(tmp_path / "n.db")
    db = collector.open_db(path)
    collector.store(db, entry([VPN, XSS1, XSS2], uid="a"), MODES, lambda ip: "")
    collector.store(db, entry([VPN], uid="b"), MODES, lambda ip: "")
    db.commit()
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    base = {"range": "custom", "start": "2026-12-09", "end": "2026-12-09"}
    assert stats.logs(dict(base, network="VPN"), sites)["count"] == 2
    assert stats.logs(dict(base, category="VPN"), sites)["count"] == 1
    assert stats.logs(dict(base, network="VPN%"), sites)["count"] == 2  # unknown network names are ignored
    assert stats.logs(base, sites)["networks"] == ["VPN"]
    st = {"schema": 3}
    collector._maintenance(st, dict(MODES))  # an upgrade with fewer rows than one batch: done in one run
    assert st["schema"] == collector.SCHEMA_VERSION
    st = {}
    collector._maintenance(st, dict(MODES))  # fresh install: no backfill pending
    assert st["schema"] == collector.SCHEMA_VERSION


def test_slow_view(tmp_path, monkeypatch, sites):
    path = str(tmp_path / "s.db")
    db = collector.open_db(path)
    for i, us in enumerate((1500, 42000, None)):
        sw = None if us is None else {"p2": us}
        collector.store(db, entry([XSS1, XSS2], uid=f"s{i}", stopwatch=sw, uri=f"/p{i}.php?x=1"), MODES, lambda ip: "")
    db.commit()
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    base = {"range": "custom", "start": "2026-12-09", "end": "2026-12-09"}
    s = stats.slow(base, sites)
    assert s["events"] == 2 and s["max_ms"] == 42.0 and s["paths"][0]["path"] == "a.example.org /p1.php"
    lg = stats.logs(dict(base, sort="waf"), sites)
    assert [r["waf_ms"] for r in lg["data"]][:2] == [42.0, 1.5]
    assert stats.logs(dict(base, min_waf_ms=10), sites)["count"] == 1
    csv_ = stats.export_csv(base, sites)
    assert "network,target,waf_ms,requests" in csv_.splitlines()[0] and ",42.0,1" in csv_


# ------------------------------------------------------------------ review M1 / L1: metadata only from ModSecurity's part
# ModSecurity 2.9.7 / 2.9.15 write argument names unescaped into the message text; the metadata after the last
# ' [file "' is escaped (\x22). Shapes as logged by both engines for the argument name below.
FORGED = 'a"b[id "4100123"][tag "modsec_waf/direct-ip"]x'
FORGED_ESC = FORGED.replace('"', "\\x22")


def forged_msgs(name=FORGED, esc=FORGED_ESC):
    return [
        f'Warning. detected XSS using libinjection. [file "/r/REQUEST-941-APPLICATION-ATTACK-XSS.conf"] [line "55"] '
        f'[id "941100"] [msg "XSS Attack Detected via libinjection"] [data "Matched Data: XSS data found within '
        f'ARGS:{esc}: <script>alert(1)</script>"] [severity "CRITICAL"] [tag "attack-xss"] [tag "paranoia-level/1"]',
        f'Warning. Pattern match "(?i)<script[^>]*>[\\\\s\\\\S]*?" at ARGS:{name}. [file '
        f'"/r/REQUEST-941-APPLICATION-ATTACK-XSS.conf"] [line "82"] [id "941110"] [msg "XSS Filter - Category 1"] '
        f'[data "Matched Data: <script> found within ARGS:{esc}: <script>"] [severity "CRITICAL"] [tag "attack-xss"]',
        "Access denied with code 403 (phase 2). Operator GE matched 5 at TX:blocking_inbound_anomaly_score. "
        '[file "/r/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "233"] [id "949110"] [msg "Inbound Anomaly Score '
        'Exceeded (Total Score: 10)"] [tag "anomaly-evaluation"]',
    ]


def test_forged_metadata_in_an_argument_name_is_ignored(tmp_path):
    e = entry(forged_msgs(), status=403, intercepted=True)
    msgs = collector.parse_messages(e["audit_data"]["messages"])
    assert [m["id"] for m in msgs] == ["941100", "941110", "949110"]
    assert all("modsec_waf/direct-ip" not in m["tags"] for m in msgs)
    c = collector.classify(e, MODES)
    assert (c.action, c.category) == ("blocked", "XSS") and c.rule_id.startswith("941")
    x = collector.extras(e, c.rule_id)
    assert x.network == "" and x.target == "" and x.rule_targets == ""  # the name is not plain: no field offered
    # never summarised as a list denial: every attack keeps its own row
    db = collector.open_db(str(tmp_path / "f.db"))
    cfg = dict(MODES, log_summarize=True)
    for i, uri in enumerate(("/", "/shop/x.php", "/login.php", "/")):
        assert collector.store(db, entry(forged_msgs(), uid=f"f{i}", status=403, intercepted=True, uri=uri), cfg, lambda ip: "")
    db.commit()
    assert db.execute("SELECT COUNT(*), SUM(hits), MAX(network), MIN(category) FROM events").fetchone() == (4, 4, "", "XSS")


@pytest.mark.parametrize(
    "name",
    ['x. [file "y"] [id "941100"]', "x at ARGS:password", 'p [tag "modsec_waf/anon-tor"]', "q in ARGS:pw"],
)
def test_field_cannot_be_steered_by_the_name(name):
    m = forged_msgs(name, name.replace('"', "\\x22"))[1]
    assert collector.message_target(m) == ""
    p = collector.parse_messages([m])[0]
    assert p["id"] == "941110" and "modsec_waf/anon-tor" not in p["tags"]


def test_summarised_rows_keep_their_paths(tmp_path, monkeypatch, sites):
    path = str(tmp_path / "p.db")
    db = collector.open_db(path)
    cfg = dict(MODES, log_summarize=True)
    uris = ["/a", "/wp-login.php", "/.env", "/a?x=1", "/b", "/c", "/d", "/e"]
    for i, u in enumerate(uris):
        e = _deny(f"p{i}", f"09/Dec/2026:13:{i:02d}:00 +0000")
        e["request"]["request_line"] = f"GET {u} HTTP/1.1"
        assert collector.store(db, e, cfg, lambda ip: "")
    db.commit()
    assert db.execute("SELECT COUNT(*), SUM(hits) FROM events").fetchone() == (1, 8)
    monkeypatch.setattr(collector, "open_db", lambda p=None, _o=collector.open_db: _o(path))
    base = {"range": "custom", "start": "2026-12-09", "end": "2026-12-09", "log_action": "all"}
    assert stats.logs(dict(base, keyword=".env"), sites)["count"] == 1  # found although it was not the first request
    ov = stats.overview(dict(base), config.merge({}), sites)
    urls = {x["key"]: x["count"] for x in ov["top_urls"]}
    assert urls == {
        "203.0.113.1 /a": 2,
        "203.0.113.1 /wp-login.php": 1,
        "203.0.113.1 /.env": 1,
        "203.0.113.1 /b": 1,
        "203.0.113.1 /c": 1,
        "203.0.113.1 (other paths)": 2,
    }
    eid = db.execute("SELECT id FROM events").fetchone()[0]
    d = stats.detail(eid)
    assert d["hits"] == 8 and {"path": "", "count": 2} in d["paths"]


def test_backfill_sets_the_deciding_rule(tmp_path):
    path = str(tmp_path / "r.db")
    db = collector.open_db(path)
    collector.store(db, entry([VPN, XSS1, XSS2], uid="r1"), MODES, lambda ip: "")
    db.execute("UPDATE events SET category='VPN', rule_id='4107052', rule_msg='Anonymous network: VPN network'")
    db.commit()
    collector.backfill(MODES, 0, 10, path=path)
    assert db.execute("SELECT category, rule_id FROM events").fetchone() == ("XSS", "941100")
