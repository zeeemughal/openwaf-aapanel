# SPDX-License-Identifier: Apache-2.0
"""Rate-limit counters: a client's record in a ModSecurity collection must always fit, whatever the rules are."""

import json
import os
import re

import pytest

from openwaf import collector, config, engine, generator, paths, ratestate, rules, watchdog

# ModSecurity 2 (apache2/persist_dbm.c collection_store) stores a collection as ONE SDBM pair: key = the collection key
# + NUL, value = 5 bytes + per variable (name + NUL + 2) + (value + NUL + 2). apr_sdbm_store refuses a pair larger than
# PAIRMAX (1008 bytes) with EINVAL - "collection_store: Failed to write to DBM file ...: Invalid argument".
PAIRMAX = 1008
IPV6_KEY = "rl:" + "2001:0db8:1234:5678:9abc:def0:1234:5678"  # the longest REMOTE_ADDR (39 characters)
DIGITS = "4294967295"  # every number at its widest (10 digits)
WEBAPPID = "x" * 16  # __name of setrsc / setsid / setuid records: "<SecWebAppId>_RESOURCE" / "_SESSION" / "_USER"


def builtins(collection: str, key: str) -> dict:
    name = {"resource": WEBAPPID + "_RESOURCE", "session": WEBAPPID + "_SESSION", "user": WEBAPPID + "_USER"}.get(
        collection, collection
    )
    return {
        "__expire_KEY": DIGITS,
        "KEY": key,
        "TIMEOUT": "2592000",
        "__key": key,
        "__name": name,
        "CREATE_TIME": DIGITS,
        "UPDATE_COUNTER": DIGITS,
        "LAST_UPDATE_TIME": DIGITS,
    }


def record_size(key: str, variables: dict) -> int:
    value = 5 + sum((len(n) + 3) + (len(v) + 3) for n, v in variables.items())
    return len(key) + 1 + value


def worst_records(pre_conf: str) -> dict:
    """{collection: worst-case record size} for the variables the generated rules can store per client."""
    names: dict = {}
    for coll, var in re.findall(r"(?:setvar|expirevar):(ip|global|resource|session|user)\.(\w+)=", pre_conf):
        names.setdefault(coll, set()).add(var.lower())
        if f"expirevar:{coll}.{var}=" in pre_conf:
            names[coll].add("__expire_" + var.lower())
    out = {}
    for coll, vs in names.items():
        variables = builtins(coll, IPV6_KEY)
        variables.update({v: DIGITS for v in vs if v != "timeout"})
        out[coll] = record_size(IPV6_KEY, variables)
    return out


def block_rule(i: int, **kw) -> dict:
    r = dict(config.DEFAULT_RATE_RULE, id=f"r{i:02d}", name=f"Rule {i}", enabled=True, penalty=86400 * 30)
    r["path"], r["match"] = f"/p{i}/", "prefix"
    r.update(kw)
    return r


def test_worst_case_record_fits_with_every_rule_enabled(sites, ctx):
    # the maximum: every enabled rule a block rule with a 30-day ban, a full-length IPv6 client, 10-digit values
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(i) for i in range(rules.MAX_ENABLED_RATE_RULES)]
    pre = generator.generate(cfg, sites, ctx)["pre.conf"]
    sizes = worst_records(pre)
    assert set(sizes) == set(rules.RATE_COLLECTIONS)
    assert max(sizes.values()) <= PAIRMAX - 100, sizes  # one counter (+ its expiry) per rule; headroom


def test_model_matches_the_engine_limit():
    # Measured on ModSecurity 2.9.15 (aaPanel's build) with a 39-character IPv6 client, every rule of one "session"
    # record at the sentinel (8 digits), a 30-day ban (TIMEOUT 2592000), SecWebAppId "default": 12 counters were
    # stored, 13 failed with "collection_store: Failed to write to DBM file". The model gives the same boundary.
    def size(n, digits=DIGITS, counter=DIGITS, webappid=WEBAPPID):
        v = builtins("session", IPV6_KEY)
        v.update({k: digits for k in ("__expire_KEY", "CREATE_TIME", "UPDATE_COUNTER", "LAST_UPDATE_TIME")})
        v["__name"] = webappid + "_SESSION"
        for i in range(n):
            v[f"rl{i:06x}"] = counter
            v[f"__expire_rl{i:06x}"] = digits
        return record_size(IPV6_KEY, v)

    measured = {"digits": "1797613338", "counter": str(10 + generator.RATE_SENTINEL_GAP), "webappid": "default"}
    assert size(12, **measured) <= PAIRMAX < size(13, **measured)
    assert size(rules.RATE_RULES_PER_COLLECTION) <= PAIRMAX - 100  # the limit used, worst case, with headroom


def test_rules_spread_over_collections(sites, ctx):
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(i) for i in range(25)]
    assert rules.normalize_rate_rules(cfg["rate_rules"]) == []
    per = {c: sum(1 for r in cfg["rate_rules"] if r["collection"] == c) for c in rules.RATE_COLLECTIONS}
    assert max(per.values()) <= rules.RATE_RULES_PER_COLLECTION and sum(per.values()) == 25
    pre = generator.generate(cfg, sites, ctx)["pre.conf"]
    assert pre.count("setrsc:rl:%{REMOTE_ADDR}") == 1
    assert "initcol:resource" not in pre and "initcol:global" not in pre  # no merge / the CRS default collections
    assert "setsid:rl:%{REMOTE_ADDR}" in pre and "setuid:rl:%{REMOTE_ADDR}" in pre


def test_migration_disables_excess_rules_with_a_notice(tmp_path):
    rs = [block_rule(i) for i in range(35)] + [block_rule(99, enabled=False)]
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"rate_rules": rs}))
    cfg = config.load(str(p))  # never raises
    on = [r for r in cfg["rate_rules"] if r["enabled"]]
    assert len(on) == rules.MAX_ENABLED_RATE_RULES and len(cfg["rate_rules"]) == 36  # nothing dropped
    assert [r["id"] for r in cfg["rate_rules"] if not r["enabled"]] == ["r30", "r31", "r32", "r33", "r34", "r99"]
    assert len(cfg["rate_notice"]) == 5 and "Rule 30" in cfg["rate_notice"][0]
    saved = json.loads(p.read_text())
    assert all(r.get("collection") in rules.RATE_COLLECTIONS for r in saved["rate_rules"] if r["enabled"])


def test_existing_collections_are_kept():
    rs = [block_rule(i, collection="user") for i in range(3)] + [block_rule(i) for i in range(3, 6)]
    assert rules.normalize_rate_rules(rs) == []
    assert [r["collection"] for r in rs[:3]] == ["user"] * 3
    assert {r["collection"] for r in rs[3:]} <= {"resource", "session"}


def test_enabling_beyond_the_cap_is_refused():
    rs = [block_rule(i) for i in range(rules.MAX_ENABLED_RATE_RULES)] + [block_rule(50, enabled=False)]
    assert rules.normalize_rate_rules(rs) == []
    extra = rs[-1]
    extra["enabled"] = True
    assert "At most 30" in rules.place_rate_rule(rs, extra)
    rs[0]["enabled"] = False
    assert rules.place_rate_rule(rs, extra) is None and extra["collection"] == rs[0]["collection"]


def test_junk_never_breaks_load(tmp_path):
    p = tmp_path / "config.json"
    p.write_text(json.dumps({"rate_rules": [block_rule(1, id="bad id!"), block_rule(2, collection="ip"), "x"]}))
    cfg = config.load(str(p))
    assert cfg["rate_rules"][0]["enabled"] is False and "invalid rule id" in cfg["rate_notice"][0]
    assert cfg["rate_rules"][1]["collection"] in rules.RATE_COLLECTIONS


def test_removed_counters_are_deleted_when_the_collection_opens(sites, ctx):
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(1, collection="resource"), block_rule(2, collection="user")]
    gone = [("resource", "rlabcdef"), ("user", "rl123456"), ("session", "rlffffff"), ("user", "rl12345\n")]
    gone.append(("resource", rules.rate_key(cfg["rate_rules"][0])))  # live again: never deleted
    pre = generator.rate_rules(cfg, sites, gone)
    init = {ln.split("id:")[1][:7]: ln for ln in pre if "setrsc:" in ln or "setuid:" in ln or "setsid:" in ln}
    assert "setvar:!resource.rlabcdef,setvar:!resource.__expire_rlabcdef" in init["4104004"]
    assert "setvar:!user.rl123456,setvar:!user.__expire_rl123456" in init["4104006"]
    assert "rlffffff" not in "\n".join(pre)  # no session rule: the collection is not opened at all
    assert "rl12345\n" not in "\n".join(pre)
    assert "!resource." + rules.rate_key(cfg["rate_rules"][0]) not in init["4104004"]


def test_long_ban_keeps_the_record():
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(1, collection="resource"), block_rule(2, collection="user", penalty=600)]
    pre = "\n".join(generator.rate_rules(cfg, {}))
    assert 'SecRule RESOURCE:TIMEOUT "@lt 2592000" "t:none,setvar:resource.TIMEOUT=2592000"' in pre
    assert "USER:TIMEOUT" not in pre  # a ban within the default record lifetime needs nothing
    lines = pre.splitlines()
    timeout = next(i for i, ln in enumerate(lines) if "RESOURCE:TIMEOUT" in ln)
    first = next(i for i, ln in enumerate(lines) if "Rate limit exceeded [Rule 1]" in ln)
    assert timeout < first  # before the deny, which ends the phase


def test_ratestate_lifetimes_and_bounds(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path))
    now = 1_800_000_000
    a = block_rule(1, collection="resource")  # 30-day ban
    b = block_rule(2, collection="user", penalty=0, window=600)
    live = ratestate.live_keys({"rate_rules": [a, b]})
    ratestate.save(live, [])
    removed, dropped = ratestate.update(ratestate.load(), {}, now)  # both removed
    assert dropped == 0
    until = {e["key"]: e["until"] for e in removed}
    assert until[rules.rate_key(a)] == now + 86400 * 30 + ratestate.MARGIN
    assert until[rules.rate_key(b)] == now + 600 + ratestate.MARGIN
    # later: the short one has expired, the ban not; a rule enabled again is never deleted
    later, _ = ratestate.update({"live": {}, "removed": removed}, {}, now + 1000)
    assert [e["key"] for e in later] == [rules.rate_key(a)]
    assert ratestate.update({"live": {}, "removed": removed}, live, now + 1000) == ([], 0)
    # bounded
    many = {f"resource:rl{i:06x}": 3600 for i in range(ratestate.MAX_ENTRIES + 50)}
    kept, dropped = ratestate.update({"live": many, "removed": []}, {}, now)
    assert len(kept) == ratestate.MAX_ENTRIES and dropped == 50
    ratestate.save({}, kept, dropped)
    assert ratestate.dropped()["count"] == 50  # shown on the Rate limiting page
    ratestate.save({}, kept)
    assert ratestate.dropped() is None


def test_ratestate_load_is_total(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path))
    f = tmp_path / "rate_removed.json"
    f.write_text(
        '{"live": {"resource:rlabcdef": NaN, "user:rl123456": 60, "user:rl12345\\n": 60, "ip:rlabcdef": 60},'
        ' "removed": [{"collection": "user", "key": "rlabcdef", "until": Infinity},'
        ' {"collection": "session", "key": "rl000001", "until": 5}, "x", {"collection": "user"}]}'
    )
    st = ratestate.load()
    assert st == {"live": {"user:rl123456": 60}, "removed": [{"collection": "session", "key": "rl000001", "until": 5}]}
    f.write_text("[1, 2]")
    assert ratestate.load() == {"live": {}, "removed": []}


def test_counter_files_are_cleared(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "DATA_DIR", str(tmp_path))
    d = tmp_path / "data"
    d.mkdir()
    names = ["www-ip.pag", "www-default_RESOURCE.dir", "www-default_SESSION.pag", "www-default_USER.dir", "www-resource.pag"]
    for n in names + ["www-other.pag"]:
        (d / n).write_text("")
    assert engine.clear_rate_counters() == 5
    assert sorted(os.listdir(d)) == ["www-other.pag"]


LINE = (
    "[Fri Dec 18 16:35:55.477709 2026] [security2:error] [pid 1:tid 2] [client 203.0.113.9:4369] ModSecurity: "
    'collection_store: Failed to write to DBM file "{}/data/www-default_RESOURCE": Invalid argument [hostname "a.example"] '
    '[uri "/x"] [unique_id "y"]\n'
)


def test_store_errors_are_counted_from_the_error_logs(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(paths, "DATA_DIR", "/www/server/modsec_waf")
    os.makedirs(paths.STATE_DIR)
    log = tmp_path / "site-error_log"
    line = LINE.format("/www/server/modsec_waf")
    log.write_text(line)  # before the first scan: not counted
    assert watchdog.scan_rate_store_errors(100, [str(log)]) == 0
    fake = (
        "[Fri Dec 18 16:35:55 2026] [security2:error] [pid 1] [client 203.0.113.9:1] ModSecurity: Warning. "
        '[uri "/ModSecurity: collection_store: Failed to write to DBM file \\"/www/server/modsec_waf/data/x\\": "]\n'
    )
    other = LINE.format("/elsewhere")
    with open(log, "a") as f:
        f.write(line + fake + other + line + line[:40])  # the last line is incomplete
    assert watchdog.scan_rate_store_errors(200, [str(log)]) == 2
    with open(log, "a") as f:
        f.write(line[40:])
    assert watchdog.scan_rate_store_errors(300, [str(log)]) == 1
    assert watchdog.rate_store_errors() == {"count": 3, "first": 200, "last": 300, "skipped_bytes": 0}
    log.write_text(line)  # rotated / truncated: read from the start
    assert watchdog.scan_rate_store_errors(400, [str(log)]) == 1
    watchdog.clear_rate_store_errors()
    assert watchdog.rate_store_errors() is None


@pytest.mark.parametrize(
    "msg,hit",
    [
        ("Access denied with code 429 (phase 1). Operator GE matched 11000000 at RESOURCE:rlab12cd.", True),
        ("Access denied with code 429 (phase 1). Operator EQ matched 1 at IP:rllogin1_ban.", True),
        ("Access denied with code 403 (phase 2). Pattern match at ARGS:rlab12cd.", False),
    ],
)
def test_repeat_hits_are_labelled(msg, hit):
    assert bool(re.search(collector.RATE_REPEAT_RE, msg, re.I)) == hit


def test_store_scan_reads_everything_in_chunks_and_reports_what_it_skips(monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(paths, "DATA_DIR", "/www/server/modsec_waf")
    os.makedirs(paths.STATE_DIR)
    log = tmp_path / "site-error_log"
    log.write_text("")
    watchdog.scan_rate_store_errors(100, [str(log)])
    line = LINE.format("/www/server/modsec_waf")
    access = line.replace("Failed to write to DBM file", "Failed to access DBM file")
    filler = "[Fri Dec 18 16:35:55 2026] [security2:error] [pid 1] ModSecurity: Warning. " + "x" * 300 + "\n"
    log.write_text(line + filler * 40 + access + filler * 40 + line)
    monkeypatch.setattr(watchdog, "SCAN_CHUNK", 1000)  # lines cross chunk boundaries
    assert watchdog.scan_rate_store_errors(200, [str(log)]) == 3  # the flood before an error no longer hides it
    with open(log, "a") as f:
        f.write(filler * 100 + line)
    monkeypatch.setattr(watchdog, "SCAN_MAX_BYTES", 5000)
    assert watchdog.scan_rate_store_errors(300, [str(log)]) == 1
    assert watchdog.rate_store_errors()["skipped_bytes"] > 0  # reported, not silently dropped


def test_ban_never_ends_before_the_window():
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(1, collection="resource", window=600, penalty=60)]
    pre = "\n".join(generator.rate_rules(cfg, {}))
    key = rules.rate_key(cfg["rate_rules"][0])
    assert f"expirevar:resource.{key}=600,setenv:MODSEC_WAF_RETRY=600" in pre
    cfg["rate_rules"] = [block_rule(1, collection="resource", window=60, penalty=900)]
    key = rules.rate_key(cfg["rate_rules"][0])
    assert f"expirevar:resource.{key}=900,setenv:MODSEC_WAF_RETRY=900" in "\n".join(generator.rate_rules(cfg, {}))
    assert ratestate.lifetime(block_rule(1, window=600, penalty=60)) == 600 + ratestate.MARGIN


def test_sentinel_is_per_rule_and_close_to_the_limit():
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(1, collection="resource", limit=20), block_rule(2, collection="user", limit=500)]
    pre = "\n".join(generator.rate_rules(cfg, {}))
    assert f"@ge {20 + generator.RATE_SENTINEL_GAP}" in pre and f"@ge {500 + generator.RATE_SENTINEL_GAP}" in pre
    assert (2**31 - 1) // generator.RATE_SENTINEL_GAP > 2000  # overlapping first hits needed to overflow a C int


@pytest.mark.parametrize("field,value", [("action", "count"), ("limit", 11), ("window", 300), ("penalty", 60)])
def test_editing_what_a_counter_means_starts_new_counters(field, value):
    r = block_rule(1)
    assert rules.rate_key(dict(r, **{field: value})) != rules.rate_key(r)
    assert rules.rate_key(dict(r, name="renamed", path="/other/")) == rules.rate_key(r)  # scope / name: kept


def test_live_keys_follow_the_generator_placement():
    cfg = {"rate_rules": [block_rule(i) for i in range(3)]}  # no collection stored (a config from elsewhere)
    live = ratestate.live_keys(cfg)
    pre = "\n".join(generator.rate_rules(cfg, {}))
    assert len(live) == 3 and all(f"setvar:!{k.replace(':', '.')}" not in pre for k in live)
    for k in live:
        coll, key = k.split(":")
        assert f"setvar:tx.{key}=1,setvar:tx.modsec_waf_rl_{coll}=1" in pre


@pytest.mark.parametrize(
    "body,warn",
    [
        ('SecAction "id:10,phase:1,pass,nolog,setsid:%{REQUEST_COOKIES.PHPSESSID}"', True),
        ('SecAction "id:10,phase:1,pass,nolog,setrsc:x"', True),
        ('SecAction "id:10,phase:1,pass,nolog,initcol:resource=x"', True),
        ('SecAction "id:10,phase:1,pass,nolog,setuid:%{ARGS.u}"', True),
        ('SecAction "id:10,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR}"', False),
    ],
)
def test_custom_rules_using_the_rate_collections_get_a_warning(body, warn):
    from openwaf import validate

    assert validate.check_custom_rules(body) is None
    assert bool(validate.custom_rules_warning(body)) == warn


def test_ban_is_re_armed_by_repeats_never_added_to():
    cfg = config.defaults()
    cfg["rate_rules"] = [
        block_rule(1, collection="resource", window=60, penalty=900),
        block_rule(2, collection="user", penalty=0),
    ]
    pre = generator.rate_rules(cfg, {})
    k1, k2 = rules.rate_key(cfg["rate_rules"][0]), rules.rate_key(cfg["rate_rules"][1])
    repeat1 = next(ln for ln in pre if f"RESOURCE:{k1.upper()}" in ln and "@ge" in ln)
    assert repeat1.endswith(f'expirevar:resource.{k1}=900"')  # sliding ban, set (not a delta)
    repeat2 = next(ln for ln in pre if f"USER:{k2.upper()}" in ln and "@ge" in ln)
    assert "expirevar" not in repeat2  # no ban: blocked until the window ends, never extended
    # expiries: no setvar on an __expire_ variable except the deletes of removed counters and the stale-expiry reset
    # (phase 5: a delta of at most a window plus the request's duration)
    assert not [ln for ln in pre if re.search(r"setvar:(?!!)\w+\.__expire_", ln) and "phase:5" not in ln]


def test_every_existing_counter_is_touched_so_it_merges():
    # a request stores its whole copy of a record; counters it only loaded would be written back as they were
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(i, collection=c) for i, c in enumerate(["resource", "resource", "session", "user"])]
    pre = generator.rate_rules(cfg, {})
    for r in cfg["rate_rules"]:
        c, k = r["collection"], rules.rate_key(r)
        assert any(
            ln.startswith(f'SecRule &{c.upper()}:{k.upper()} "@eq 1"') and ln.endswith(f'setvar:{c}.{k}=+0"') for ln in pre
        )


def test_a_stale_expiry_is_reset_before_the_record_is_stored():
    cfg = config.defaults()
    cfg["rate_rules"] = [block_rule(1, collection="user", window=300, penalty=0)]
    pre = generator.rate_rules(cfg, {})
    k = rules.rate_key(cfg["rate_rules"][0])
    line = next(ln for ln in pre if "phase:5" in ln)
    assert line.startswith(f'SecRule USER:__expire_{k} "@le %{{TIME_EPOCH}}"')  # equal to now = expired (same second)
    # a small fixed grace, not a window: parallel requests from the old window add seconds, not whole windows
    assert line.endswith(f'setvar:user.__expire_{k}=%{{TIME_EPOCH}},setvar:user.__expire_{k}=+2"')
    assert f"__expire_{k}=+300" not in "\n".join(pre)
