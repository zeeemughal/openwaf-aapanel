# SPDX-License-Identifier: Apache-2.0
import io
import json
import os
import time
import zlib

import pytest


from openwaf import collector, paths

MODES = {
    "_modes": {"global": "block", "hosts": {"second.example.org": "detect"}},
    "inbound_threshold": 5,
    "outbound_threshold": 4,
}


def test_every_fixture_is_classified_as_recorded(events):
    for ev in events:
        act, cat, rid, msg, rids, score = collector.classify(ev["entry"], MODES)
        assert (act, cat) == (ev["expect_action"], ev["expect_category"]), ev["entry"]["request"]["request_line"]


def test_classify_returns_named_fields(events):
    c = collector.classify(events[0]["entry"], MODES)
    assert (c.action, c.category) == (events[0]["expect_action"], events[0]["expect_category"])
    assert c == tuple(c) and len(c) == 6  # still unpacks like the old tuple


def test_server_label_requires_protection_mode(events):
    ev = next(e for e in events if e["expect_action"] == "server")
    monitor = dict(MODES, _modes={"global": "detect", "hosts": {}})
    assert collector.classify(ev["entry"], monitor)[0] == "monitored"


def test_rate_limit_repeat_hit_without_message_is_rate_limit():
    entry = {
        "audit_data": {
            "messages": [],
            "action": {"intercepted": True, "phase": 1, "message": "Operator GT matched 20 at IP:rlabc123_c."},
        },
        "request": {"headers": {"Host": "a.org"}},
        "response": {"status": 429},
    }
    act, cat = collector.classify(entry, MODES)[:2]
    assert (act, cat) == ("blocked", "Rate limit")


def test_parse_messages_and_targets(events):
    ev = next(e for e in events if e["expect_category"] == "XSS" and e["expect_action"] == "blocked")
    msgs = collector.parse_messages(ev["entry"]["audit_data"]["messages"])
    assert any(m["id"].startswith("941") and m["severity"] == "CRITICAL" for m in msgs)
    assert any(t.startswith("ARGS") for t in collector.suggest_targets(ev["entry"]))


def _db(tmp_path):
    return collector.open_db(str(tmp_path / "waf.db"))


def test_store_skips_low_score_unless_enabled(tmp_path):
    db = _db(tmp_path)
    entry = {
        "transaction": {"transaction_id": "x1", "time": "09/Dec/2026:13:29:10.688653 +0000", "remote_address": "203.0.113.5"},
        "request": {"request_line": "GET / HTTP/1.1", "headers": {"Host": "a.org"}},
        "response": {"status": 200},
        "audit_data": {"messages": []},
    }
    assert collector.store(db, entry, MODES, lambda ip: "") is False
    assert collector.store(db, entry, dict(MODES, log_lowscore=True), lambda ip: "") is True


def test_store_truncates_body_and_compresses(tmp_path, events):
    db = _db(tmp_path)
    entry = json.loads(json.dumps(events[0]["entry"]))
    entry["request"]["body"] = ["A" * 200000]
    entry["transaction"]["transaction_id"] = "big"
    assert collector.store(db, entry, MODES, lambda ip: "GB")
    blob, country = db.execute("SELECT detail, country FROM events WHERE uid='big'").fetchone()
    d = json.loads(zlib.decompress(blob))
    assert len(d["request"]["body"]) < 70000 and d["request"]["body"].endswith("[truncated]") and country == "GB"
    assert "stopwatch" not in d["audit_data"]


def test_enforce_size_deletes_oldest(tmp_path):
    path = tmp_path / "waf.db"
    db = collector.open_db(str(path))
    assert db.execute("PRAGMA auto_vacuum").fetchone()[0] == 2  # new databases free space on delete
    blob = os.urandom(4000)  # incompressible, ~4 KB per row
    db.executemany(
        "INSERT INTO events(uid, ts, site, action, detail) VALUES (?,?,?,?,?)",
        [(f"u{i}", 1000 + i, "a.org", "blocked", blob) for i in range(2000)],
    )
    db.commit()
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    size_before = path.stat().st_size
    deleted = collector.enforce_size(db, 2 * 1024 * 1024)
    assert deleted > 0
    oldest = db.execute("SELECT MIN(ts) FROM events").fetchone()[0]
    assert oldest == 1000 + deleted  # the oldest rows went first
    page = db.execute("PRAGMA page_size").fetchone()[0]
    used = (db.execute("PRAGMA page_count").fetchone()[0] - db.execute("PRAGMA freelist_count").fetchone()[0]) * page
    assert used <= 2 * 1024 * 1024
    assert path.stat().st_size <= 2.2 * 1024 * 1024 < size_before  # the file itself shrinks on disk
    assert collector.enforce_size(db, 2 * 1024 * 1024) == 0


def test_run_reads_audit_log_incrementally_and_rotates(monkeypatch, tmp_path, events):
    data = tmp_path / "data"
    for d in ("logs", "state", "db"):
        (data / d).mkdir(parents=True)
    monkeypatch.setattr(paths, "AUDIT_LOG", str(data / "logs/audit.log"))
    monkeypatch.setattr(paths, "DB_FILE", str(data / "db/waf.db"))
    monkeypatch.setattr(paths, "CONFIG_FILE", str(data / "config.json"))
    monkeypatch.setattr(paths, "MODES_FILE", str(data / "state/site_modes.json"))
    monkeypatch.setattr(collector, "STATE_FILE", str(data / "state/collector.json"))
    monkeypatch.setattr(collector, "LOCK_FILE", str(data / "state/collector.lock"))
    (data / "state/site_modes.json").write_text(json.dumps(MODES["_modes"]))
    log = data / "logs/audit.log"
    lines = [json.dumps(e["entry"]) for e in events]
    log.write_text("\n".join(lines[:5]) + "\n" + lines[5][:40])  # last line still being written
    assert collector.run(quiet=True) == 5
    with open(log, "a") as f:
        f.write(lines[5][40:] + "\n" + "\n".join(lines[6:]) + "\n")
    assert collector.run(quiet=True) == len(lines) - 5
    assert collector.run(quiet=True) == 0  # nothing new
    monkeypatch.setattr(collector, "ROTATE_BYTES", 10)
    with open(log, "a") as f:
        f.write("\n")
    collector.run(quiet=True)
    assert log.stat().st_size == 0  # fully read -> truncated in place


@pytest.mark.parametrize(
    "msg",
    [
        "Request body no files data length is larger than the configured limit (1048576).. Deny with code (413)",
        "Request body (Content-Length) is larger than the configured limit (67108864).",
    ],
)
def test_body_over_limit_is_labelled(msg):
    """Bodies over the limits are rejected by the engine (413) without a rule id; they must still show up as blocked."""
    entry = {
        "audit_data": {"messages": [msg], "action": {}},
        "request": {"headers": {"Host": "a.org"}},
        "response": {"status": 413},
    }
    act, cat, rid, rmsg = collector.classify(entry, MODES)[:4]
    assert (act, cat, rid) == ("blocked", "Request body too large", "") and rmsg.startswith("Request body")


def test_iter_lines_is_linear_and_keeps_partial_tail():
    """200k short lines in 64 KB chunks: the old `buf = buf[nl+1:]` copied the whole buffer per line (quadratic)."""
    lines = [b'{"n": %d}' % i for i in range(200000)]
    data = b"\n".join(lines) + b"\n" + b'{"partial"'
    t = time.time()
    got = list(collector.iter_lines(io.BytesIO(data), chunk_size=65536))
    assert time.time() - t < 5
    assert [g[0] for g in got] == lines
    assert got[-1][1] == len(data) - len(b'{"partial"')  # offset after the last complete line
    f = io.BytesIO(b"abc\ndef")
    f.seek(4)
    assert list(collector.iter_lines(f)) == []  # resumes mid-file, partial line not returned


def test_multipart_signal_is_a_protocol_violation_let_through():
    msg = (
        'Warning. Operator GT matched 0 at TX:modsec_waf_mp_data. [file "/www/server/modsec_waf/conf/pre.conf"] '
        '[line "90"] [id "4100133"] [msg "Multipart: a file part with an empty file name carries data (logged only)"] '
        '[data "1 file parts with content, 0 with a file name"] [severity "WARNING"] [tag "modsec_waf"] '
        '[tag "modsec_waf/multipart"]'
    )
    entry = {"audit_data": {"messages": [msg], "action": {}}, "request": {"headers": {"Host": "a.org"}},
             "response": {"status": 200}}  # fmt: skip
    c = collector.classify(entry, MODES)
    assert (c.action, c.category, c.rule_id) == ("monitored", "Protocol violation", "4100133")


# ModSecurity's own messages for bodies it cannot parse (ModSecurity 2.9.15, as in the audit log): 500, no rule id
PARSE_ERRORS = {
    "JSON": ["JSON parser error: parse error: premature EOF\n", "JSON parser error: parse error: premature EOF\n"],
    "XML": ["XML parser error: XML: Failed to parse document."],
    "Multipart": ["Multipart parsing error: Multipart: Final boundary missing."],
}


def body_entry(messages, status=500, host="waftest.example.org", intercepted=False):
    return {
        "transaction": {"time": "18/Dec/2026:16:00:00 +0000", "remote_address": "203.0.113.9", "transaction_id": "t1"},
        "request": {"request_line": "POST /api/x HTTP/1.1", "headers": {"Host": host}},
        "response": {"status": status},
        "audit_data": {"messages": messages, "action": {"intercepted": True} if intercepted else {}},
    }


@pytest.mark.parametrize("kind", sorted(PARSE_ERRORS))
@pytest.mark.parametrize("host", ["waftest.example.org", "second.example.org"])  # Protection / Monitor
def test_body_parse_error_is_a_blocked_event(kind, host):
    c = collector.classify(body_entry(PARSE_ERRORS[kind], host=host), MODES)
    assert (c.action, c.category, c.rule_id, c.rule_ids) == ("blocked", "Body parse error", "", "")
    assert c.rule_msg == f"{kind} request body could not be parsed (cut off or malformed)"


def test_body_parse_error_is_stored_without_low_score_logging(tmp_path):
    db = collector.open_db(str(tmp_path / "w.db"))
    assert collector.store(db, body_entry(PARSE_ERRORS["JSON"]), dict(MODES, log_lowscore=False), lambda ip: "GB")
    row = db.execute("SELECT site, ip, uri, status, action, category, rule_msg FROM events").fetchone()
    assert row == ("waftest.example.org", "203.0.113.9", "/api/x", 500, "blocked", "Body parse error",
                   "JSON request body could not be parsed (cut off or malformed)")  # fmt: skip


@pytest.mark.parametrize(
    "messages,status,intercepted",
    [
        (PARSE_ERRORS["XML"], 200, False),  # not refused
        ([], 500, False),  # the application's own 500
        # a rule that answers 500 itself (phase 1): its event, not a parse error
        (PARSE_ERRORS["XML"] + ['Access denied with code 500 (phase 1). [file "/x.conf"] [line "1"] [id "1001"]'], 500, True),
        # client text that mentions the engine message is never the engine message
        (['Warning. Pattern match "x" at ARGS:JSON parser error. [file "/c.conf"] [line "1"] [id "942100"]'], 500, False),
        (["Request body: JSON parser error: forged"], 500, False),
    ],
)
def test_not_a_body_parse_error(messages, status, intercepted):
    assert collector.classify(body_entry(messages, status, intercepted=intercepted), MODES).category != "Body parse error"


def test_parse_error_rule_400_has_the_same_type():
    msg = (
        'Access denied with code 400 (phase 2). Match of "eq 0" against "REQBODY_ERROR" required. '
        '[file "/www/server/modsec_waf/conf/main.conf"] [line "9"] [id "200002"] [msg "Failed to parse request body."]'
    )
    c = collector.classify(body_entry([msg], 400, intercepted=True), MODES)
    assert (c.action, c.category, c.rule_id) == ("blocked", "Body parse error", "200002")


def test_engine_message_quoting_request_data_has_no_metadata():
    # some engine messages quote part headers; text in them must never become a rule id / tag
    forged = (
        'Multipart parsing error: Multipart: Invalid part header (colon missing): x [id "4100110"] [tag "modsec_waf/ip-block"].'
    )
    (m,) = collector.parse_messages([forged])
    assert m["id"] == "" and m["tags"] == []
    c = collector.classify(body_entry([forged]), MODES)
    assert c.category == "Body parse error" and c.rule_ids == ""


SQLI_MSG = (
    'Warning. detected SQLi using libinjection. [file "/crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] '
    '[id "942100"] [msg "SQL Injection Attack Detected via libinjection"] [severity "CRITICAL"] [tag "attack-sqli"]'
)
MONITOR_TWIN = (
    'Warning. Match of "eq 0" against "REQBODY_ERROR" required. [file "/www/server/modsec_waf/conf/pre.conf"] '
    '[line "80"] [id "4100140"] [msg "Request body could not be parsed - passed on uninspected (Monitor)"] '
    '[severity "WARNING"] [tag "modsec_waf"] [tag "modsec_waf/body-parse"]'
)
STREAM_ERR = 'Multipart parsing error: Multipart: Invalid Content-Disposition header (-12): name="r" junk'


def monitor_cfg():
    return dict(MODES, _modes={"global": "detect", "hosts": {}})


def test_monitor_malformed_body_then_app_500_keeps_the_attack():
    # Monitor: a body malformed while it was read goes on to the app; the app answers 500. That is not the engine
    # refusing the body: the attack (and the twin's note) are kept.
    entry = body_entry([STREAM_ERR, SQLI_MSG, SQLI_MSG.replace("942100", "942190"), MONITOR_TWIN], status=500)
    c = collector.classify(entry, monitor_cfg())
    assert (c.action, c.category) == ("monitored", "SQL injection")
    assert "942100" in c.rule_ids and "4100140" in c.rule_ids


def test_monitor_malformed_body_alone_is_a_body_parse_error_let_through():
    c = collector.classify(body_entry([STREAM_ERR, MONITOR_TWIN], status=200), monitor_cfg())
    assert (c.action, c.category, c.rule_id) == ("monitored", "Body parse error", "4100140")


def test_cut_off_body_keeps_phase1_matches():
    vpn = (
        'Warning. IPmatchFromFile: "203.0.113.9" matched. [file "/c/pre.conf"] [line "9"] [id "4107052"] '
        '[msg "Anonymous network: VPN"] [severity "WARNING"] [tag "modsec_waf"] [tag "modsec_waf/anon-vpn"]'
    )
    c = collector.classify(body_entry(PARSE_ERRORS["JSON"] + [vpn]), monitor_cfg())
    assert (c.action, c.category, c.rule_ids) == ("blocked", "Body parse error", "4107052")


@pytest.mark.parametrize(
    "forged",
    [
        ' [file "x.conf"] [line "1"] [id "4100110"] [msg "forged"] [severity "CRITICAL"] [tag "modsec_waf/country"]',
        ' [file "x.conf"] [id "4104001"] [msg "forged"] [tag "modsec_waf/ratelimit"]',
        '[file "x"][id "942100"][tag "attack-sqli"]',
    ],
)
def test_engine_body_messages_never_carry_metadata(forged):
    for prefix in (
        'Multipart parsing error: Multipart: Invalid Content-Disposition header (-12): name="q"',
        "Multipart parsing error: Multipart: Duplicate part header: x",
        "JSON parsing error: x",
        "Request body (Content-Length) is larger than the configured limit (1).",
    ):
        (m,) = collector.parse_messages([prefix + forged])
        assert (m["id"], m["tags"], m["file"]) == ("", [], ""), prefix
    # next to a real attack on a Monitor site: still the attack, never a rate-limit count or a country block
    entry = body_entry([STREAM_ERR + forged, SQLI_MSG, SQLI_MSG.replace("942100", "942190"), MONITOR_TWIN], status=200)
    c = collector.classify(entry, monitor_cfg())
    assert (c.action, c.category) == ("monitored", "SQL injection") and "4100110" not in c.rule_ids
    assert collector.extras(entry, c.rule_id).network == ""


def test_pcre_limit_message_keeps_its_rule_id():
    msg = (
        'Rule 55d0c3a8f2b8 [id "942100"][file "/crs/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"][line "66"] - '
        "Execution error - PCRE limits exceeded (-8): (null)."
    )
    (m,) = collector.parse_messages([msg])
    assert m["id"] == "942100" and m["file"] == "REQUEST-942-APPLICATION-ATTACK-SQLI.conf"


def test_backfill_relabels_old_parse_error_rule_rows(tmp_path):
    path = str(tmp_path / "w.db")
    db = collector.open_db(path)
    msg = (
        'Access denied with code 400 (phase 2). Match of "eq 0" against "REQBODY_ERROR" required. '
        '[file "/www/server/modsec_waf/conf/main.conf"] [line "9"] [id "200002"] [msg "Failed to parse request body."]'
    )
    assert collector.store(db, body_entry([msg], 400, intercepted=True), MODES, lambda ip: "")
    db.execute("UPDATE events SET category='Other', rule_id='', rule_msg=''")  # as 1.7 stored it
    db.commit()
    db.close()
    assert collector.backfill(MODES, 0, 100, path)[0] == 1
    db = collector.open_db(path)
    assert db.execute("SELECT category, rule_id FROM events").fetchone() == ("Body parse error", "200002")
