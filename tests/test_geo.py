# SPDX-License-Identifier: Apache-2.0
"""Country database: source choice (user-country default, DB-IP optional), no automatic fallback, upgrade keeps DB-IP."""

import json
import os

import pytest

from openwaf import config, engine, geo, panel, paths, util


def fake_csv(n=100001):
    """n /24 ranges in 30.x and 31.x, all 'PK', plus one GB range and one IPv6 range."""
    rows = ["{0}.{1}.{2}.0,{0}.{1}.{2}.255,PK".format(30 + i // 65536, (i // 256) % 256, i % 256) for i in range(n)]
    rows.append("81.2.69.0,81.2.69.255,GB")
    rows.append("2a00:1450::,2a00:1450:ffff:ffff:ffff:ffff:ffff:ffff,GB")
    return "\n".join(rows) + "\n"


@pytest.fixture
def clean_geo(tmp_path, monkeypatch):
    """Own country-database and state directories (geo.py reads paths.* when it runs)."""
    monkeypatch.setattr(paths, "GEO_DIR", str(tmp_path / "geo"))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path / "state"))
    os.makedirs(paths.STATE_DIR)


def test_default_is_user_country(tmp_path, clean_geo):
    assert config.defaults()["geo_source"] == "user"
    assert config.load(str(tmp_path / "none.json"))["geo_source"] == "user"  # new install


def test_upgrade_with_dbip_database_keeps_dbip(tmp_path, clean_geo):
    def old_config():
        f = tmp_path / "config.json"
        f.write_text(json.dumps({"enabled": True}))  # 1.4 config: no geo_source
        return str(f)

    assert config.load(old_config())["geo_source"] == "user"  # no database built yet
    with open(paths.STATE_DIR + "/geo_version", "w") as fh:
        fh.write("2026-12")
    f = old_config()
    assert config.load(f)["geo_source"] == "dbip"  # DB-IP built -> keep it
    assert util.read_json(f)["geo_source"] == "dbip"  # and saved, decided once
    (tmp_path / "config.json").write_text(json.dumps({"geo_source": "user"}))
    assert config.load(f)["geo_source"] == "user"  # explicit choice wins


def test_build_lookup_and_switch(clean_geo, monkeypatch):
    calls = []

    def dl(name, version):
        def f(have=""):
            calls.append((name, have))
            return (version, None) if have == version else (version, fake_csv())

        return f

    monkeypatch.setitem(geo.DOWNLOAD, "dbip", dl("dbip", "2026-12"))
    monkeypatch.setitem(geo.DOWNLOAD, "user", dl("user", "2026-12-10"))
    assert geo.update("dbip") is True
    assert geo.installed() == ("dbip", "2026-12")
    assert geo.lookup("81.2.69.9") == "GB" and geo.lookup("30.0.5.1") == "PK" and geo.lookup("2a00:1450::1") == "GB"
    assert geo.update("dbip") is False  # same version: nothing rebuilt
    assert calls[-1] == ("dbip", "2026-12")
    assert geo.update("user") is True  # switching always downloads
    assert calls[-1] == ("user", "")
    assert geo.installed() == ("user", "2026-12-10")
    assert geo.lookup("30.0.5.1") == "PK"  # lookup sees the rebuilt DB


def test_failed_download_keeps_database_in_use(clean_geo, monkeypatch):
    monkeypatch.setitem(geo.DOWNLOAD, "dbip", lambda have="": ("2026-12", fake_csv()))
    geo.update("dbip")

    def boom(have=""):
        raise RuntimeError("network down")

    monkeypatch.setitem(geo.DOWNLOAD, "user", boom)
    with pytest.raises(RuntimeError):
        geo.update("user")
    assert geo.installed() == ("dbip", "2026-12")  # no switch, no fallback either way
    assert geo.lookup("81.2.69.9") == "GB"


def test_incomplete_download_is_rejected(clean_geo, monkeypatch):
    monkeypatch.setitem(geo.DOWNLOAD, "user", lambda have="": ("2026-12-10", fake_csv(500)))
    with pytest.raises(RuntimeError):
        geo.update("user")
    assert geo.installed() == ("", "")


@pytest.mark.parametrize(
    "country,country_sites,applied",
    [
        ({"mode": "off", "list": []}, {}, False),
        ({"mode": "block", "list": ["CN"]}, {}, True),
        # global rule off, but one site has its own rule: its list must be rebuilt from the new database too
        ({"mode": "off", "list": []}, {"a.org": {"setting": "own", "own_mode": "allow", "own_list": ["GB"]}}, True),
        ({"mode": "off", "list": []}, {"a.org": {"setting": "off"}}, False),
    ],
)
def test_database_update_reapplies_when_any_country_rule_is_active(monkeypatch, country, country_sites, applied):
    calls = []
    cfg = dict(config.defaults(), country=dict(country), network_exempt_paths=[], country_sites=country_sites)
    monkeypatch.setattr(config, "load", lambda: cfg)
    monkeypatch.setattr(panel, "sites", lambda: {"a.org": {"domains": ["a.org"]}, "b.org": {"domains": ["b.org"]}})
    monkeypatch.setattr(engine, "apply", lambda c, s=None: calls.append(c) or {"status": True, "msg": "ok"})
    assert geo.regenerate_config() is applied
    assert len(calls) == int(applied)


def test_lookup_notices_a_rebuilt_database(clean_geo, monkeypatch):
    """The panel process lives across rebuilds: the lru_cache and the open connection must not keep old answers."""
    monkeypatch.setitem(geo.DOWNLOAD, "dbip", lambda have="": ("2026-11", fake_csv()))
    geo.update("dbip")
    assert geo.lookup("81.2.69.9") == "GB"
    monkeypatch.setitem(geo.DOWNLOAD, "dbip", lambda have="": ("2026-12", fake_csv().replace(",GB", ",IE")))
    geo.update("dbip", force=True)
    assert geo.lookup("81.2.69.9") == "IE"
    assert geo.lookup("10.1.2.3") == "LAN" and geo.lookup("not an ip") == ""


def test_reapply_is_skipped_while_another_change_holds_the_lock(monkeypatch):
    def busy(timeout=None):
        raise util.LockTimeout("busy")

    monkeypatch.setattr(config, "lock", busy)
    assert geo.regenerate_config() is False
