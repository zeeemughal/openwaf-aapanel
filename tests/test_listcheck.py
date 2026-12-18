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
        ("2001:db8::/16", True),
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
        ("203.0.113.0/24", True),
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
