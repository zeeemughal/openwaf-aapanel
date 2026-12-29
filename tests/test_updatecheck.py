# SPDX-License-Identifier: Apache-2.0
"""Update notice: one request a day at most, strict versions, our own link, never breaks the Overview."""

import json
import os

import pytest

from openwaf import config, lists, paths, updatecheck as uc


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path))
    return tmp_path


def answer(body, status=200):
    calls = []

    def fetch(url, headers):
        calls.append((url, dict(headers)))
        return uc.Response(status, body if isinstance(body, bytes) else json.dumps(body).encode())

    fetch.calls = calls
    return fetch


REL = {"tag_name": "v1.9.0", "draft": False, "prerelease": False, "published_at": "2026-12-20T10:00:00Z",
       "html_url": "https://evil.example/x", "body": "<script>alert(1)</script>"}  # fmt: skip
NOW = 1_800_000_000.0


def no_sleep(_s):
    pass


def test_disabled_makes_no_request(state):
    f = answer(REL)
    assert uc.run(False, f, NOW, no_sleep) is None and f.calls == []
    assert uc.status(False, "1.8.0") == {"enabled": False, "current": "1.8.0"}


def test_a_newer_release_is_shown_with_our_own_link(state):
    f = answer(REL)
    new = uc.run(True, f, NOW, no_sleep)
    assert new["ok"] and new["latest"] == "1.9.0"
    url, headers = f.calls[0]
    assert url == "https://api.github.com/repos/zeeemughal/openwaf-aapanel/releases/latest"
    assert headers == {"User-Agent": "openwaf-update-check", "Accept": "application/vnd.github+json"}  # nothing else
    s = uc.status(True, "1.8.0")
    assert s["update_available"] and s["release_url"] == "https://github.com/zeeemughal/openwaf-aapanel/releases/tag/v1.9.0"
    assert "evil" not in json.dumps(s) and "script" not in json.dumps(s)  # GitHub's URL / text never used
    assert not uc.status(True, "1.9.0")["update_available"] and not uc.status(True, "2.0.0")["update_available"]


def test_at_most_once_a_day_and_a_future_check_time_does_not_silence_it(state):
    f = answer(REL)
    uc.run(True, f, NOW, no_sleep)
    assert uc.run(True, f, NOW + 3600, no_sleep) is None and len(f.calls) == 1
    assert uc.run(True, f, NOW + uc.MIN_INTERVAL + 1, no_sleep) is not None
    with open(uc.state_path(), "w") as fh:
        json.dump({"checked_at": NOW + 365 * 86400}, fh)  # the clock was ahead
    assert uc.run(True, f, NOW, no_sleep) is None  # counts as "now": asks again within a day, not in a year
    assert uc.run(True, f, NOW + uc.MIN_INTERVAL + 1, no_sleep) is not None


@pytest.mark.parametrize(
    "body,status,error",
    [
        (b"not json", 200, "not JSON"),
        ([1, 2], 200, "not a release"),
        (dict(REL, tag_name="1.9.0"), 200, "vX.Y.Z"),
        (dict(REL, tag_name="v1.9.0-rc1"), 200, "vX.Y.Z"),
        (dict(REL, tag_name="v01.9.0"), 200, "vX.Y.Z"),
        (dict(REL, tag_name="v1.9.0\n"), 200, "vX.Y.Z"),
        (dict(REL, tag_name="v1.9.0<b>"), 200, "vX.Y.Z"),
        (dict(REL, prerelease=True), 200, "pre-release"),
        (dict(REL, draft=1), 200, "pre-release"),
        (b'{"tag_name": NaN}', 200, "not JSON"),
        (b"", 403, "rate limit"),
        (b"", 429, "rate limit"),
        (b"", 404, "no release"),
        (b"", 500, "HTTP 500"),
    ],
)
def test_bad_answers_are_could_not_check(state, body, status, error):
    uc.run(True, answer(REL), NOW, no_sleep)  # a good one first: it is kept
    new = uc.run(True, answer(body, status), NOW + uc.MIN_INTERVAL + 1, no_sleep)
    assert not new["ok"] and error in new["error"] and new["latest"] == "1.9.0"


def test_network_errors_show_only_their_class(state):
    def fail(url, headers):
        raise OSError("proxy says <b>hello</b>")

    new = uc.run(True, fail, NOW, no_sleep)
    assert new["error"] == "network error (OSError)"


def test_the_whole_request_has_one_deadline(monkeypatch):
    import threading

    release = threading.Event()

    def hang(url, headers, cap, hosts=()):  # a name lookup, TLS handshake or trickling server that does not finish
        release.wait(5)
        return uc.Response(200, b"{}")

    monkeypatch.setattr(uc, "_get", hang)
    with pytest.raises(uc.CheckError, match="timed out"):
        uc.https_get(uc.API_URL, uc.request_headers(), timeout=0.3)
    release.set()


def test_the_answer_is_capped(_no_real_update_check, monkeypatch):
    real_get = _no_real_update_check  # the real reader; the network part (the opener) is replaced below
    import io

    class Resp(io.BytesIO):
        status = 200
        headers: dict = {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    class Opener:
        def open(self, request, timeout):
            return Resp(b"x" * (uc.MAX_BYTES + 10))

    monkeypatch.setattr(uc.urllib.request, "build_opener", lambda *a: Opener())
    with pytest.raises(uc.CheckError, match="too large"):
        real_get(uc.API_URL, uc.request_headers(), uc.MAX_BYTES)
    Resp.headers = {"Content-Length": str(uc.MAX_BYTES + 1)}
    with pytest.raises(uc.CheckError, match="too large"):
        real_get(uc.API_URL, uc.request_headers(), uc.MAX_BYTES)


def test_dismiss_hides_only_that_version(state):
    uc.run(True, answer(REL), NOW, no_sleep)
    uc.dismiss("1.9.0")
    assert uc.status(True, "1.8.0")["dismissed"] is True
    uc.run(True, answer(dict(REL, tag_name="v1.9.1")), NOW + uc.MIN_INTERVAL + 1, no_sleep)
    assert uc.status(True, "1.8.0")["dismissed"] is False  # a newer release shows again
    with pytest.raises(ValueError):
        uc.dismiss("1.9.1<script>")


@pytest.mark.parametrize(
    "content",
    ['{"checked_at": Infinity}', '{"checked_at": 1e400}', '{"latest": NaN}', "[1, 2]", "[[[[", '"x"',
     '{"latest": {"a": 1}, "checked_at": [1], "error": 5}', '{"latest": "9.9.9", "published_at": "<b>"}'],
)  # fmt: skip
def test_a_damaged_state_never_breaks_the_status(state, content):
    with open(uc.state_path(), "w") as fh:
        fh.write(content)
    with open(uc.dismissed_path(), "w") as fh:
        fh.write(content)
    s = uc.status(True, "1.8.0")
    assert s["enabled"] is True and isinstance(s.get("checked_at", 0), int)
    assert "<b>" not in json.dumps(s)
    assert uc.run(True, answer(REL), NOW, no_sleep)["ok"]  # and checks go on


def test_the_daily_job_never_reapplies_or_fails_because_of_it(state, monkeypatch, tmp_path):
    monkeypatch.setattr(paths, "CONFIG_FILE", str(tmp_path / "config.json"))

    def boom(*a, **k):
        raise RuntimeError("anything")

    monkeypatch.setattr(uc, "run", boom)
    lists.update_check()  # never raises
    (tmp_path / "config.json").write_text(json.dumps({"update_check": False}))
    seen = []
    monkeypatch.setattr(uc, "run", lambda enabled, *a, **k: seen.append(enabled))
    lists.update_check()
    assert seen == [False]
    assert "engine" not in uc.__dict__ and "panel" not in uc.__dict__  # no path to rules or Apache


@pytest.mark.parametrize(
    "content,enabled",
    [
        (None, True),  # no settings file yet: the default
        ("{}", True),
        ('{"update_check": true}', True),
        ('{"update_check": "1"}', True),
        ('{"update_check": false}', False),
        ('{"update_check": "0"}', False),  # a string is read like every other setting (to_bool), never as "truthy"
        ('{"update_check": "false"}', False),
        ('{"update_check": "off"}', False),
        ("{broken", False),  # the settings cannot be read: no request (a damaged file never turns it back on)
        ("[]", False),
    ],
)
def test_the_setting_is_read_like_the_others_and_a_damaged_file_means_no_check(monkeypatch, tmp_path, content, enabled):
    f = tmp_path / "config.json"
    if content is not None:
        f.write_text(content)
    monkeypatch.setattr(paths, "CONFIG_FILE", str(f))
    assert lists.update_check_enabled() is enabled


def test_the_check_runs_in_its_own_process_not_inside_the_list_job(monkeypatch):
    started, ran = [], []
    monkeypatch.setattr(lists, "update", lambda *a, **k: None)
    monkeypatch.setattr(lists.panel, "start_script", lambda name, *a, **k: started.append(name))
    monkeypatch.setattr(lists, "update_check", lambda: ran.append(1))
    assert lists.main(["lists.py", "update"]) == 0
    assert started == ["update_check.py"] and ran == []  # lib/lists.py ends without waiting for the check
    assert lists.main(["update_check.py", "update-check"]) == 0 and ran == [1]


def test_the_entry_point_exists():
    p = os.path.join(os.path.dirname(paths.__file__), "..", "lib", "update_check.py")
    with open(p) as f:
        assert '"update-check"' in f.read()


def test_default_is_on():
    assert config.defaults()["update_check"] is True
    assert os.path.basename(uc.state_path()) == "update_check.json"
