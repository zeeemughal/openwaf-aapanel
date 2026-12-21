# SPDX-License-Identifier: Apache-2.0
import os
import sys
import tempfile

# Must be set before the openwaf package is imported: tests never touch a real panel or /www.
_TMP = tempfile.mkdtemp(prefix="openwaf-test-")
os.environ["OPENWAF_NO_PANEL"] = "1"
os.environ["OPENWAF_DATA"] = os.path.join(_TMP, "data")
os.environ["OPENWAF_APACHE"] = os.path.join(_TMP, "apache")
os.environ["OPENWAF_INCLUDE"] = os.path.join(_TMP, "0.openwaf.conf")
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modsec_waf"))

import json  # noqa: E402

import pytest  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

SITES = {
    "waftest.example.org": {"id": 1, "domains": ["waftest.example.org", "www.waftest.example.org"]},
    "second.example.org": {"id": 2, "domains": ["second.example.org"]},
}


@pytest.fixture
def events():
    with open(os.path.join(FIXTURES, "events.json")) as f:
        return json.load(f)


@pytest.fixture
def sites():
    return json.loads(json.dumps(SITES))


@pytest.fixture
def ctx():
    return {
        "conf_dir": "/www/server/modsec_waf/conf",
        "data_dir": "/www/server/modsec_waf",
        "log_dir": "/www/server/modsec_waf/logs",
        "crs_rules_dir": "/www/server/modsec_waf/crs/current/rules",
        "crs_files": None,
        "unicode_map": True,
        "crs_setup_version": 4310,
        "modsec_version": "2.9.15",
        "custom_rules": None,
        "geo_nets": lambda cc: {"GB": ["2.16.0.0/13", "2a00:1450::/32"], "PK": ["39.32.0.0/11"]}.get(cc, []),
    }


@pytest.fixture(autouse=True)
def _no_real_update_check(monkeypatch):
    """Tests never ask GitHub: the update check's real reader is replaced, and a test that reaches it FAILS at teardown
    (an exception raised in the check's worker thread, or caught by check(), would otherwise go unnoticed)."""
    from openwaf import updatecheck

    calls: list = []

    def blocked(url, *a, **k):
        calls.append(url)
        raise AssertionError("a test tried a real request to GitHub")

    real_get = updatecheck._get  # https_get runs this in its worker thread: blocking it blocks every request
    monkeypatch.setattr(updatecheck, "_get", blocked)
    yield real_get
    assert not calls, f"a test tried a real request to GitHub: {calls}"
