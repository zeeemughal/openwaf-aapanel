# SPDX-License-Identifier: Apache-2.0
"""Downloaded lists: entries in special address space or implausibly wide are never applied."""

import json
import os

import pytest

from openwaf import anon, geo, listcheck, paths
from test_geo import fake_csv


@pytest.mark.parametrize(
    "entry,ok",
    [
        ("0.0.0.0/0", False),
        ("::/0", False),
        ("0.0.0.0/1", False),
        ("128.0.0.0/1", False),
        ("8.0.0.0/7", False),  # wider than /8
        ("8.0.0.0/8", True),
        ("2000::/3", False),
        ("2a00::/16", True),
        ("2001::/15", False),
        ("10.1.2.0/24", False),  # private
        ("192.168.1.1", False),
        ("100.64.0.1", False),  # carrier-grade NAT
        ("127.0.0.1", False),
        ("169.254.1.1", False),
        ("224.0.0.1", False),
        ("::1", False),
        ("fe80::1", False),
        ("fd00::1", False),
        ("::ffff:1.2.3.4", False),
        ("1.2.3.4", True),
        ("81.2.69.0/24", True),
        ("2a00:1450::/32", True),
    ],
)
def test_sane(entry, ok):
    accepted, rejected = listcheck.sane([entry])
    assert (accepted == [entry]) == ok and (rejected == [entry]) != ok


def test_country_prefix_floor_is_wider():
    assert listcheck.sane(["6.0.0.0/7"], listcheck.MIN_GEO_PREFIX)[0] == ["6.0.0.0/7"]
    assert listcheck.sane(["0.0.0.0/5"], listcheck.MIN_GEO_PREFIX)[1] == ["0.0.0.0/5"]


@pytest.fixture
def anon_dir(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "ANON_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path))
    return tmp_path


GOOD = [f"20.{2 * i}.0.0/16" for i in range(120)]  # not adjacent: merging keeps them


@pytest.mark.parametrize("name", ["tor", "crawlers"])
@pytest.mark.parametrize("bad", ["0.0.0.0/0", "::/0", "10.0.0.0/8", "127.0.0.1", "0.0.0.0/1"])
def test_bad_entries_are_dropped_from_block_and_exemption_lists(anon_dir, monkeypatch, name, bad):
    body = "\n".join(GOOD + [bad])
    if name == "crawlers":  # a JSON list (the exemption: a 0.0.0.0/0 in it would exempt everybody)
        key = "ipv6Prefix" if ":" in bad else "ipv4Prefix"
        items = [{"ipv4Prefix": g} for g in GOOD] + [{key: bad}]
        body = json.dumps({"prefixes": items})
    monkeypatch.setattr(anon, "_fetch", lambda url: body)
    anon.update_one(name)
    written = (anon_dir / f"{name}.txt").read_text().split()
    assert bad not in written and len(written) == len(GOOD)


def test_list_that_merges_into_a_too_wide_range_is_refused(anon_dir, monkeypatch):
    (anon_dir / "datacenter.txt").write_text("198.51.100.0/24\n")
    # 5000+ entries that together cover 32.0.0.0/7: each one is fine, the merged range is wider than /8
    body = (
        "\n".join(f"{32 + i // 256}.{i % 256}.0.0/16" for i in range(512))
        + "\n"
        + "\n".join(f"203.0.{i // 256}.{i % 256}" for i in range(5000))
    )
    monkeypatch.setattr(anon, "_fetch", lambda url: body)
    with pytest.raises(RuntimeError, match="too wide"):
        anon.update_one("datacenter")
    assert (anon_dir / "datacenter.txt").read_text() == "198.51.100.0/24\n"  # the list in use is kept


def test_country_rows_in_special_space_or_too_wide_are_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "GEO_DIR", str(tmp_path / "geo"))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(paths.STATE_DIR)
    text = fake_csv() + "0.0.0.0,255.255.255.255,US\n10.0.0.0,10.255.255.255,GB\n::,ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff,PK\n"
    text += "1.1.1.1,1.1.1.0,GB\n" + "2.0.0.0,2.0.0.255,G1\n"  # reversed range, non-letter code
    geo.build("2026-12-18", text, "user")
    gb = (tmp_path / "geo/cc/GB.txt").read_text().split()
    assert "10.0.0.0/8" not in gb and "81.2.69.0/24" in gb
    assert not (tmp_path / "geo/cc/US.txt").exists()
    assert "::/1" not in (tmp_path / "geo/cc/PK.txt").read_text()
    assert geo.lookup("8.8.8.8") == ""  # the 0.0.0.0-255.255.255.255 row is not in the lookup either


@pytest.mark.parametrize(
    "raw",
    [
        "2a00::%z\n127.0.0.0/16",  # a scope id hiding a second line
        "2a00::%eth0",
        "fe80::1%1",
        "1.2.3.4\n10.0.0.0/8",
        "1.2.3.4\x00",
        "1.2.3.٤",  # an Arabic-Indic digit
        "１.2.3.4",  # a full-width digit
        "1.2.3.4 # comment",
        "1.2.3.4/8\r",
    ],
)
def test_only_plain_ip_text_is_accepted(raw):
    from openwaf.util import norm_ip

    if not raw.endswith("\r"):  # norm_ip strips surrounding white space first
        assert norm_ip(raw) is None
    accepted, rejected = listcheck.sane([raw])
    assert accepted == [] and len(rejected) == 1


def test_scope_id_cannot_smuggle_a_line_into_a_list(anon_dir, monkeypatch):
    rows = [f"{20 + i // 128}.{2 * (i % 128)}.0.0/16" for i in range(10001)] + ['"2a00::%z\n127.0.0.0/16"']
    monkeypatch.setattr(anon, "_fetch", lambda url: "\n".join(rows))
    anon.update_one("relay")
    written = (anon_dir / "relay.txt").read_text()
    assert "127.0.0.0" not in written and "%" not in written and "2a00::" not in written


@pytest.mark.parametrize(
    "entry",
    ["::808:808", "2002:808:808::/48", "2001:0:4136:e378::/64", "2001:db8::/32", "198.18.0.0/15", "3fff::/20",
     "100::/64", "64:ff9b:1::/48", "192.0.2.0/24", "192.88.99.0/24", "203.0.113.7", "::ffff:0:808:808",
     "2001:10::/28", "5f00::/16", "192.0.0.170"],
)  # fmt: skip
def test_iana_special_ranges_are_rejected(entry):
    assert listcheck.sane([entry])[0] == []


def test_exemption_lists_have_a_narrower_floor(anon_dir, monkeypatch):
    good = [f"20.{2 * i}.0.0/16" for i in range(120)]
    body = {"prefixes": [{"ipv4Prefix": g} for g in good] + [{"ipv4Prefix": "40.0.0.0/12"}, {"ipv6Prefix": "2a00::/20"}]}
    monkeypatch.setattr(anon, "_fetch", lambda url: json.dumps(body))
    anon.update_one("crawlers")
    written = (anon_dir / "crawlers.txt").read_text().split()
    assert "40.0.0.0/12" not in written and "2a00::/20" not in written and len(written) == 120


def test_country_rows_are_clipped_not_dropped(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "GEO_DIR", str(tmp_path / "geo"))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(paths.STATE_DIR)
    # a real-looking US row that contains TEST-NET-3 (203.0.113.0/24): the rest of the row stays US
    geo.build("2026-12-18", fake_csv() + "203.0.112.0,203.0.115.255,US\n", "user")
    us = (tmp_path / "geo/cc/US.txt").read_text().split()
    assert us == ["203.0.112.0/24", "203.0.114.0/23"]
    assert geo.lookup("203.0.112.9") == "US" and geo.lookup("203.0.114.9") == "US" and geo.lookup("203.0.113.9") in ("", "LAN")
