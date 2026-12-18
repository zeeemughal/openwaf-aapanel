# SPDX-License-Identifier: Apache-2.0
"""Downloads find CA certificates although the Python's default CA paths are missing or empty (GitHub issue #4)."""

import os
import ssl
import subprocess
import sys
import textwrap
import urllib.error

import pytest

from openwaf import util

PLUGIN_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modsec_waf")
SYSTEM_BUNDLE = next((p for p in util.SYSTEM_CA_BUNDLES if os.path.isfile(p)), None)


def _run(code: str, env: dict) -> str:
    out = subprocess.run(
        [sys.executable, "-c", textwrap.dedent(code)],
        env=dict(os.environ, **env),
        cwd=PLUGIN_DIR,
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    return out.stdout.strip()


@pytest.mark.skipif(SYSTEM_BUNDLE is None, reason="no system CA bundle on this machine")
def test_reporter_setup_missing_cafile_and_empty_capath(tmp_path):
    # the reporter's box: the default CA file does not exist and the default CA directory exists but is empty
    empty = tmp_path / "certs"
    empty.mkdir()
    env = {"SSL_CERT_FILE": str(tmp_path / "missing.pem"), "SSL_CERT_DIR": str(empty)}
    code = """
        import ssl
        from openwaf import util
        print(ssl.create_default_context().cert_store_stats()["x509_ca"])
        ctx, source = util.tls_context()
        print(ctx.cert_store_stats()["x509_ca"], source)
        print(ctx.verify_mode == ssl.CERT_REQUIRED, ctx.check_hostname)
    """
    plain, ours, checks = _run(code, env).splitlines()
    assert plain == "0"  # what Python alone loads there: nothing - every download failed
    n, source = ours.split(" ", 1)
    assert int(n) > 10 and source == SYSTEM_BUNDLE
    assert checks == "True True"  # verification never off


def test_first_existing_bundle_is_added(tmp_path):
    if SYSTEM_BUNDLE is None:
        pytest.skip("no system CA bundle on this machine")
    ctx, source = util.tls_context((str(tmp_path / "nope.crt"), SYSTEM_BUNDLE))
    assert source == SYSTEM_BUNDLE
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname


def test_unusable_bundle_is_skipped(tmp_path):
    bad = tmp_path / "bad.crt"
    bad.write_text("not a certificate\n")
    good = SYSTEM_BUNDLE or util._certifi_bundle()
    if not good:
        pytest.skip("no CA bundle on this machine")
    _, source = util.tls_context((str(bad), good))
    assert source == good


def test_certifi_only_without_system_bundle(tmp_path, monkeypatch):
    if SYSTEM_BUNDLE is None:
        pytest.skip("no CA bundle to stand in for certifi")
    monkeypatch.setattr(util, "_certifi_bundle", lambda: SYSTEM_BUNDLE)
    _, source = util.tls_context((str(tmp_path / "a"), str(tmp_path / "b")))
    assert source == SYSTEM_BUNDLE
    monkeypatch.setattr(util, "_certifi_bundle", lambda: None)
    ctx, source = util.tls_context((str(tmp_path / "a"),))
    assert source == "Python defaults only" and ctx.verify_mode == ssl.CERT_REQUIRED


def test_verify_failure_explains_what_to_do(monkeypatch):
    def fail(*a, **k):
        raise urllib.error.URLError(ssl.SSLCertVerificationError(1, "certificate verify failed"))

    monkeypatch.setattr(util.urllib.request, "urlopen", fail)
    with pytest.raises(RuntimeError, match="ca-certificates"):
        util.http_get("https://example.org/x")


def test_other_errors_unchanged(monkeypatch):
    def fail(*a, **k):
        raise urllib.error.URLError(OSError("connection refused"))

    monkeypatch.setattr(util.urllib.request, "urlopen", fail)
    with pytest.raises(urllib.error.URLError):
        util.http_get("https://example.org/x")


def test_download_uses_the_context(monkeypatch):
    seen = {}

    class R:
        headers = {"Last-Modified": "x"}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"ok"

    def urlopen(req, timeout, context):
        seen["ctx"] = context
        return R()

    monkeypatch.setattr(util.urllib.request, "urlopen", urlopen)
    assert util.http_get("https://example.org/x") == (b"ok", "x")
    assert isinstance(seen["ctx"], ssl.SSLContext) and seen["ctx"].verify_mode == ssl.CERT_REQUIRED
