# SPDX-License-Identifier: Apache-2.0
"""List updates: normal churn applies by itself; abnormal updates are held (the list in use stays) for review."""

import hashlib
import json
import os
import shutil
import threading
import urllib.error

import pytest

from openwaf import anon, config, generator, geo, listguard, paths
from test_geo import fake_csv

DAY = listguard.DAY
BASE = [f"{20 + i // 120}.{2 * (i % 120)}.0.0/16" for i in range(5001)]  # 5001 non-adjacent /16s (datacenter minimum)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "ANON_DIR", str(tmp_path / "anon"))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(paths.STATE_DIR)
    serve = {"body": "\n".join(BASE)}
    monkeypatch.setattr(anon, "_fetch", lambda url: serve["body"])
    return serve


def run(names=("datacenter",)):
    changed, held = [], []
    anon.update(list(names), changed=changed, held_changed=held)
    return changed, held, anon.status()


def in_use(name="datacenter"):
    with open(anon.path(name)) as f:
        return f.read().split()


def test_normal_churn_applies_abnormal_change_is_held(env):
    assert run()[0] == ["datacenter"]  # first download: nothing to compare with
    env["body"] = "\n".join(BASE[:-10] + ["99.0.0.0/16", "99.2.0.0/16"])  # normal churn
    changed, held, st = run()
    assert changed == ["datacenter"] and held == [] and "refused" not in st["datacenter"]
    before = in_use()
    env["body"] = "\n".join(BASE + ["1.0.0.0/8", "11.0.0.0/8"])  # two more /8s at once: far beyond a day of churn
    changed, held, st = run()
    assert changed == [] and held == ["datacenter"] and in_use() == before  # the list in use stays
    r = st["datacenter"]["refused"]
    assert "IPv4: added" in r["problem"] and r["summary"].startswith("IPv4: added")
    with open(anon.held_path("datacenter"), "rb") as f:
        assert hashlib.sha256(f.read()).hexdigest() == r["sha256"]
    assert r["monitor"] is True and anon.held_available(st) == {"datacenter": anon.held_path("datacenter")}
    # the next normal download applies by itself and ends the hold
    env["body"] = "\n".join(BASE[:-10] + ["99.0.0.0/16", "99.2.0.0/16", "99.4.0.0/16"])
    changed, held, st = run()
    assert changed == ["datacenter"] and held == ["datacenter"] and "refused" not in st["datacenter"]
    assert st["datacenter"]["cooling"]["since"]  # parts of the held change stay held for a while
    assert anon.held_available(st) == {}


def test_monitor_uses_the_held_list_block_never_does(env, sites, ctx):
    run()
    env["body"] = "\n".join(BASE + ["1.0.0.0/8", "11.0.0.0/8"])
    run()
    held = anon.held_available()
    files = {"datacenter": anon.path("datacenter")}
    cfg = config.defaults()
    for mode, want in (("monitor", anon.held_path("datacenter")), ("block", anon.path("datacenter"))):
        cfg["anon"] = dict(cfg["anon"], categories={"datacenter": mode})
        pre = "\n".join(generator.anon_rules(cfg, sites, dict(ctx, anon_files=files, anon_held=held)))
        assert f"@ipMatchFromFile {want}" in pre
    assert anon.held_path("datacenter") not in "\n".join(
        generator.anon_rules(dict(cfg, anon=dict(cfg["anon"], categories={"datacenter": "block"})), sites,
                             dict(ctx, anon_files=files, anon_held=held))
    )  # fmt: skip


def test_a_held_file_that_does_not_match_its_sha_is_never_used(env):
    run()
    env["body"] = "\n".join(BASE + ["1.0.0.0/8", "11.0.0.0/8"])
    run()
    with open(anon.held_path("datacenter"), "a") as f:
        f.write("10.0.0.0/8\n")
    assert anon.held_available() == {}


def test_accept_is_bound_to_the_reviewed_sha(env):
    run()
    env["body"] = "\n".join(BASE + ["1.0.0.0/8", "11.0.0.0/8"])
    run()
    sha = anon.status()["datacenter"]["refused"]["sha256"]
    with pytest.raises(RuntimeError, match="changed since"):
        anon.accept("datacenter", "0" * 64)
    assert anon.accept("datacenter", sha).startswith("IPv4: added")
    assert "1.0.0.0/8" in in_use() and "refused" not in anon.status()["datacenter"]
    with pytest.raises(RuntimeError, match="nothing is held"):
        anon.accept("datacenter", sha)


def test_beyond_the_hard_limit_needs_its_own_confirmation(env):
    run()
    huge = [f"{n}.0.0.0/8" for n in (1, 3, 5, 7, 9)]  # five /8s: beyond the hard limit (four)
    env["body"] = "\n".join(BASE + huge)
    st = run()[2]
    r = st["datacenter"]["refused"]
    assert r["beyond_hard_cap"] is True
    with pytest.raises(RuntimeError, match="hard limit"):
        anon.accept("datacenter", r["sha256"])
    anon.accept("datacenter", r["sha256"], beyond_hard_cap=True)
    assert "9.0.0.0/8" in in_use()


def test_cooling_off_keeps_most_of_a_held_change_out(env):
    run()
    env["body"] = "\n".join(BASE + ["1.0.0.0/8", "11.0.0.0/8"])
    run()
    env["body"] = "\n".join(BASE)  # back to the list in use: the hold ends
    run()
    env["body"] = "\n".join(BASE + ["1.0.0.0/9"])  # half of a held /8 comes back right away: more than half a day's allowance
    st = run()[2]
    assert "space held on" in st["datacenter"]["refused"]["problem"]


def test_creep_is_bounded_by_the_30_day_budget(env, monkeypatch):
    clock = {"now": 1_800_000_000.0}
    monkeypatch.setattr(anon.time, "time", lambda: clock["now"])
    monkeypatch.setattr(listguard.time, "time", lambda: clock["now"])
    run()
    added = []
    problem = ""
    for day in range(1, 30):  # a /9 a day: under a day's cap, but far more than a month's
        clock["now"] += DAY
        added.append(f"{30 + day}.0.0.0/9")
        env["body"] = "\n".join(BASE + added)
        st = run()[2]
        problem = (st["datacenter"].get("refused") or {}).get("problem", "")
        if problem:
            break
    assert "30-day budget" in problem and day < 10


def test_only_network_errors_age_the_list(env, monkeypatch):
    run()
    t0 = anon.status()["datacenter"]["confirmed"]

    def bad_source(url):
        return "1.2.3.4\n"  # far too few entries: the source's mistake

    monkeypatch.setattr(anon, "_fetch", bad_source)
    run()
    assert anon.status()["datacenter"]["confirmed"] >= t0 and anon.status()["datacenter"]["error"]

    def offline(url):
        raise urllib.error.URLError("unreachable")

    before = anon.status()["datacenter"]["confirmed"]
    monkeypatch.setattr(anon.time, "time", lambda: before + 5 * DAY)
    monkeypatch.setattr(anon, "_fetch", offline)
    run()
    assert anon.status()["datacenter"]["confirmed"] == before  # the network failed: the list in use ages


def test_one_list_update_at_a_time(env):
    run()
    started, release = threading.Event(), threading.Event()

    def hold():
        with anon.lists_lock():
            started.set()
            release.wait(10)

    t = threading.Thread(target=hold)
    t.start()
    started.wait(10)
    try:
        assert anon.update(["datacenter"]) == {}  # refused at once
    finally:
        release.set()
        t.join()


# ---------------------------------------------------------------- country database


def gb_csv(gb_rows: int) -> str:
    """fake_csv() plus `gb_rows` /24 GB rows in 81.x."""
    return fake_csv() + "".join(f"81.{i // 256}.{i % 256}.0,81.{i // 256}.{i % 256}.255,GB\n" for i in range(gb_rows))


@pytest.fixture
def geoenv(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "GEO_DIR", str(tmp_path / "geo"))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(paths.STATE_DIR)


def test_first_download_and_source_switch_are_never_held(geoenv):
    geo.build("2026-12-01", gb_csv(2000), "user", watch=({"GB"}, set()))
    geo.build("2026-12", gb_csv(100), "dbip", watch=({"GB"}, set()))  # another source: no comparison
    assert geo.installed() == ("dbip", "2026-12") and geo.held() == {}


def test_a_country_on_an_allow_list_losing_much_space_is_held(geoenv):
    geo.build("2026-12-01", gb_csv(2000), "user", watch=({"GB"}, set()))
    geo.build("2026-12-02", gb_csv(1900), "user", watch=({"GB"}, set()))  # -5%: normal
    assert geo.installed()[1] == "2026-12-02"
    with pytest.raises(geo.Held, match="GB .*loses"):
        geo.build("2026-12-03", gb_csv(1500), "user", watch=({"GB"}, set()))  # -21%: held
    assert geo.installed()[1] == "2026-12-02" and geo.held()["version"] == "2026-12-03"
    geo.build("2026-12-03", gb_csv(1500), "user", watch=(set(), set()))  # GB not in use: applies, ends the hold
    assert geo.installed()[1] == "2026-12-03" and geo.held() == {}


def test_small_countries_need_an_absolute_change_too(geoenv):
    geo.build("2026-12-01", gb_csv(100), "user", watch=({"GB"}, set()))
    geo.build("2026-12-02", gb_csv(60), "user", watch=({"GB"}, set()))  # -40% but only 10,240 addresses
    assert geo.installed()[1] == "2026-12-02"


def test_a_country_on_a_block_list_gaining_much_space_is_held_and_accept_is_bound(geoenv):
    geo.build("2026-12-01", gb_csv(1000), "user", watch=(set(), {"GB"}))
    with pytest.raises(geo.Held, match="GB .*gains"):
        geo.build("2026-12-02", gb_csv(1300), "user", watch=(set(), {"GB"}))
    h = geo.held()
    with pytest.raises(RuntimeError, match="changed since"):
        geo.accept("x" * 64)
    geo.accept(h["sha256"])
    assert geo.installed()[1] == "2026-12-02" and geo.held() == {}
    with open(os.path.join(paths.GEO_DIR, "cc", "GB.txt")) as f:
        assert len(f.read().split()) >= 1  # the accepted database is the one in use


def test_held_state_is_shown_with_reason_and_sha(geoenv):
    geo.build("2026-12-01", gb_csv(1000), "user", watch=({"GB"}, set()))
    with pytest.raises(geo.Held):
        geo.build("2026-12-02", gb_csv(500), "user", watch=({"GB"}, set()))
    with open(geo.held_file()) as f:
        h = json.load(f)
    assert {"problem", "sha256", "version", "source", "since"} <= set(h)


# ---------------------------------------------------------------- review of #13


def test_a_slow_shift_of_an_allowed_country_is_held_by_the_30_day_budget(geoenv):
    rows = 2000
    geo.build("2026-12-01", gb_csv(rows), "user", watch=({"GB"}, set()))
    held = None
    for day in range(2, 12):
        rows = int(rows * 0.91)  # just under 10% a day: never held by the per-update rule
        try:
            geo.build(f"2026-12-{day:02d}", gb_csv(rows), "user", watch=({"GB"}, set()))
        except geo.Held as e:
            held = (day, str(e))
            break
    assert held and "compared with 30 days ago" in held[1] and held[0] <= 5


def test_a_large_blocked_country_cannot_gain_a_slash8_in_one_update(geoenv):
    big = "36.0.0.0,39.255.255.255,CN\n40.0.0.0,43.255.255.255,CN\n44.0.0.0,47.255.255.255,CN\n"  # 12 /8s: 10% > a /8
    geo.build("2026-12-01", fake_csv() + big, "user", watch=(set(), {"CN"}))
    with pytest.raises(geo.Held, match="CN .*gains"):
        geo.build("2026-12-02", fake_csv() + big + "50.0.0.0,50.255.255.255,CN\n", "user", watch=(set(), {"CN"}))


def test_a_failed_hold_never_lets_accept_install_another_build(geoenv):
    geo.build("2026-12-01", gb_csv(2000), "user", watch=({"GB"}, set()))
    with pytest.raises(geo.Held):
        geo.build("2026-12-02", gb_csv(1500), "user", watch=({"GB"}, set()))  # A: reviewed
    reviewed = geo.held()["sha256"]

    def fail(*a, **k):
        raise OSError("disk full")

    real = geo.json.dump
    geo.json.dump = fail
    try:
        with pytest.raises(OSError):
            geo.build("2026-12-03", gb_csv(200), "user", watch=({"GB"}, set()))  # B: its record cannot be written
    finally:
        geo.json.dump = real
    assert geo.held()["version"] == "2026-12-02"  # the held build is still A, with A's record
    geo.accept(reviewed)
    assert geo.installed()[1] == "2026-12-02"


def test_a_held_build_changed_on_disk_is_not_accepted(geoenv):
    geo.build("2026-12-01", gb_csv(2000), "user", watch=({"GB"}, set()))
    with pytest.raises(geo.Held):
        geo.build("2026-12-02", gb_csv(1500), "user", watch=({"GB"}, set()))
    with open(geo.held_dir() + "/cc/GB.txt", "a") as f:
        f.write("1.0.0.0/8\n")
    with pytest.raises(RuntimeError, match="does not match"):
        geo.accept(geo.held()["sha256"])
    assert geo.installed()[1] == "2026-12-01"


def test_a_source_switch_starts_a_new_baseline(geoenv):
    geo.build("2026-12-01", gb_csv(2000), "user", watch=({"GB"}, set()))
    assert geo.baseline() == {}
    geo.build("2026-12", gb_csv(100), "dbip", watch=({"GB"}, set()))  # not compared with the other source
    assert geo.baseline()["source"] == "dbip"


@pytest.mark.parametrize("content", ["[]", '"x"', '{"datacenter": []}', "[[[["])
def test_a_damaged_list_state_never_breaks_updates(env, content):
    with open(anon.state_file(), "w") as f:
        f.write(content)
    assert anon.status() == {} or all(isinstance(v, dict) for v in anon.status().values())
    assert run()[0] == ["datacenter"] and anon.held_available() == {}


def test_held_files_are_per_content_and_cleaned_up(env):
    run()
    env["body"] = "\n".join(BASE + ["1.0.0.0/8", "11.0.0.0/8"])
    run()
    first = anon.held_path("datacenter")
    env["body"] = "\n".join(BASE + ["1.0.0.0/8", "13.0.0.0/8"])
    run()
    second = anon.held_path("datacenter")
    assert first != second and os.path.exists(first) and os.path.exists(second)  # a file rules refer to never changes
    assert anon.cleanup_held([]) == 1 and not os.path.exists(first) and os.path.exists(second)  # the state keeps it
    env["body"] = "\n".join(BASE)
    run()  # back to the list in use: the hold ends
    assert anon.cleanup_held([]) == 1 and not os.path.exists(second)


# ---------------------------------------------------------------- review of #13 (low items)


def test_held_files_are_cleaned_up_only_under_the_list_update_lock(monkeypatch):
    from openwaf import engine
    from openwaf.util import LockTimeout

    seen = []
    monkeypatch.setattr(anon, "cleanup_held", lambda keep: seen.append(list(keep)))

    class Busy:
        def __enter__(self):
            raise LockTimeout("lists.lock")

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(anon, "lists_lock", lambda: Busy())
    engine.cleanup_held({"anon_held": {"datacenter": "/x"}})
    assert seen == []  # a list update is running (it may be writing a hold): not now

    held = []

    class Free:
        def __enter__(self):
            held.append(True)

        def __exit__(self, *a):
            held.append(False)
            return False

    monkeypatch.setattr(anon, "lists_lock", lambda: Free())
    engine.cleanup_held({"anon_held": {"datacenter": "/x"}})
    assert seen == [["/x"]] and held == [True, False]


def test_an_accepted_country_database_starts_the_30_day_budget_again(geoenv):
    import gzip

    geo.build("2026-12-01", gb_csv(2000), "user", watch=({"GB"}, set()))
    with pytest.raises(geo.Held):
        geo.build("2026-12-02", gb_csv(1500), "user", watch=({"GB"}, set()))
    geo.accept(geo.held()["sha256"])
    snaps = geo._snapshots()
    assert len(snaps) == 1  # only the accepted database: the copy from before it is gone
    with open(snaps[0][1], "rb") as f:
        ref = json.loads(gzip.decompress(f.read()))
    gb = sum(int(b, 16) - int(a, 16) + 1 for a, b in ref["v4"]["GB"])
    assert gb < 1600 * 256  # the accepted GB (1,500 /24s), not the 2,000 of the database before


# ---------------------------------------------------------------- countries in use: gains and losses, IPv4 and IPv6

US_12 = "82.0.0.0,82.15.255.255,US\n"  # a /12 of a country no rule uses
BIG_CN = "36.0.0.0,39.255.255.255,CN\n40.0.0.0,43.255.255.255,CN\n44.0.0.0,47.255.255.255,CN\n"  # 12 /8s
GB_V6 = "2a01::,2a01:f:ffff:ffff:ffff:ffff:ffff:ffff,GB\n"  # a /28


def test_a_country_on_a_block_rule_losing_much_is_held(geoenv):
    geo.build("2026-12-01", gb_csv(1000), "user", watch=(set(), {"GB"}))
    with pytest.raises(geo.Held, match="GB .*loses"):
        geo.build("2026-12-02", fake_csv(), "user", watch=(set(), {"GB"}))
    assert geo.installed()[1] == "2026-12-01"


def test_a_country_on_an_allow_rule_gaining_much_is_held(geoenv):
    geo.build("2026-12-01", gb_csv(1000) + US_12, "user", watch=({"GB"}, set()))
    geo.build("2026-12-02", gb_csv(1000), "user", watch=({"GB"}, set()))  # no rule uses US: applies
    assert geo.installed()[1] == "2026-12-02"
    with pytest.raises(geo.Held, match="GB .*gains"):
        geo.build("2026-12-03", gb_csv(1000) + US_12.replace("US", "GB"), "user", watch=({"GB"}, set()))
    assert geo.installed()[1] == "2026-12-02"


def test_a_large_country_on_an_allow_rule_cannot_gain_a_slash8_at_once(geoenv):
    us = "50.0.0.0,50.255.255.255,US\n"
    geo.build("2026-12-01", fake_csv() + BIG_CN + us, "user", watch=({"CN"}, set()))
    with pytest.raises(geo.Held, match="CN .*gains"):  # 8% of CN, but a /8
        geo.build("2026-12-02", fake_csv() + BIG_CN + us.replace("US", "CN"), "user", watch=({"CN"}, set()))


def test_gains_are_counted_on_the_countrys_own_ranges(geoenv):
    us = "82.0.0.0,82.0.255.255,US\n"
    geo.build("2026-12-01", gb_csv(1000) + us, "user", watch=({"GB"}, set()))
    with pytest.raises(geo.Held, match="GB .*gains 65,536 IPv4"):
        geo.build("2026-12-02", gb_csv(1000) + us + us.replace("US", "GB"), "user", watch=({"GB"}, set()))


def test_a_watched_country_without_addresses_gets_only_the_floor(geoenv):
    geo.build("2026-12-01", fake_csv(), "user", watch=(set(), {"FR"}))
    with pytest.raises(geo.Held, match=r"FR .*gains 65,536 IPv4 addresses \(it had no IPv4\)"):  # per update
        geo.build("2026-12-02", fake_csv() + "82.0.0.0,82.0.255.255,FR\n", "user", watch=(set(), {"FR"}))
    geo.build("2026-12-02", fake_csv() + "82.0.0.0,82.0.0.255,FR\n", "user", watch=(set(), {"FR"}))  # below a /16
    assert geo.installed()[1] == "2026-12-02"


def test_ipv6_losses_and_gains_of_a_country_in_use_are_held(geoenv):
    geo.build("2026-12-01", fake_csv() + GB_V6, "user", watch=({"GB"}, set()))
    with pytest.raises(geo.Held, match="GB .*loses .*of IPv6"):
        geo.build("2026-12-02", fake_csv(), "user", watch=({"GB"}, set()))


def test_ipv6_gains_of_a_blocked_country_are_held(geoenv):
    geo.build("2026-12-01", fake_csv(), "user", watch=(set(), {"GB"}))
    with pytest.raises(geo.Held, match="GB .*gains .*of IPv6"):
        geo.build("2026-12-02", fake_csv() + GB_V6, "user", watch=(set(), {"GB"}))


def test_dbip_limits(geoenv):
    geo.build("2026-12", gb_csv(2000) + GB_V6, "dbip", watch=({"GB"}, set()))
    geo.build("2027-01", gb_csv(1500), "dbip", watch=({"GB"}, set()))  # IPv4 -25%, IPv6 -94%: applies
    assert geo.installed()[1] == "2027-01"
    with pytest.raises(geo.Held, match="GB .*loses .*IPv4"):
        geo.build("2027-02", gb_csv(1000), "dbip", watch=({"GB"}, set()))  # -33%


def test_a_missing_or_damaged_history_holds_until_accepted(geoenv):
    geo.build("2026-12-01", gb_csv(1000), "user", watch=({"GB"}, set()))
    shutil.rmtree(geo._history_dir())
    with pytest.raises(geo.Held, match="missing or not readable"):
        geo.build("2026-12-02", gb_csv(1001), "user", watch=({"GB"}, set()))
    geo.accept(geo.held()["sha256"])  # starts the history again
    assert geo.installed()[1] == "2026-12-02" and len(geo._snapshots()) == 1
    with open(geo._snapshots()[0][1], "wb") as f:
        f.write(b"not gzip")
    with pytest.raises(geo.Held, match="missing or not readable"):
        geo.build("2026-12-03", gb_csv(1002), "user", watch=({"GB"}, set()))


def test_an_install_from_before_starts_the_history(geoenv):
    import gzip

    geo.build("2026-12-01", fake_csv() + GB_V6, "user", watch=({"GB"}, set()))
    os.remove(geo._history_flag())
    p = geo._snapshots()[0][1]
    with gzip.open(p, "rt") as f:
        old = json.load(f)
    del old["v6"]  # a copy kept before 1.8.2: IPv4 only
    with open(p, "wb") as f:
        f.write(gzip.compress(json.dumps(old).encode()))
    geo.build("2026-12-02", fake_csv() + GB_V6 + "82.0.0.0,82.0.0.255,PK\n", "user", watch=({"GB"}, set()))
    assert geo.installed()[1] == "2026-12-02"
    shutil.rmtree(geo._history_dir())  # an install from before 1.8: no copies yet
    os.remove(geo._history_flag())
    geo.build("2026-12-03", fake_csv() + GB_V6, "user", watch=({"GB"}, set()))
    assert geo.installed()[1] == "2026-12-03" and os.path.exists(geo._history_flag())
    with gzip.open(geo._snapshots()[0][1], "rt") as f:
        assert "GB" in json.load(f)["v6"]
