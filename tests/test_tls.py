# SPDX-License-Identifier: Apache-2.0
"""Downloads find CA certificates although the Python's default CA paths are missing or empty (GitHub issue #4)."""

import functools
import http.server
import os
import shutil
import ssl
import subprocess
import sys
import textwrap
import threading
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


def verify_error(code: int) -> urllib.error.URLError:
    e = ssl.SSLCertVerificationError(1, "certificate verify failed")
    e.verify_code = code
    return urllib.error.URLError(e)


@pytest.mark.parametrize(
    "code,hint",
    [
        (20, util.CA_HINT),  # unable to get local issuer certificate: no CA certificates
        (19, util.CA_HINT),
        (62, util.NAME_HINT),  # host name mismatch
        (64, util.NAME_HINT),
        (10, util.OTHER_HINT),  # expired
    ],
)
def test_verify_failure_explains_what_to_do(monkeypatch, code, hint):
    def fail(*a, **k):
        raise verify_error(code)

    monkeypatch.setattr(util.urllib.request, "urlopen", fail)
    with pytest.raises(util.TLSVerifyError) as e:
        util.http_get("https://example.org/x")
    assert str(e.value).startswith(hint)


def test_dbip_keeps_the_hint_for_the_settings_page(monkeypatch):
    from openwaf import geo

    def fail(*a, **k):
        raise verify_error(20)

    monkeypatch.setattr(util.urllib.request, "urlopen", fail)
    with pytest.raises(util.TLSVerifyError, match="ca-certificates"):
        geo.download_dbip()
    with pytest.raises(util.TLSVerifyError, match="ca-certificates"):
        geo.download_user()


def test_list_errors_are_kept_for_the_page(monkeypatch, tmp_path):
    from openwaf import anon, paths

    monkeypatch.setattr(paths, "ANON_DIR", str(tmp_path))
    monkeypatch.setattr(paths, "STATE_DIR", str(tmp_path))

    def fail(*a, **k):
        raise verify_error(20)

    monkeypatch.setattr(util.urllib.request, "urlopen", fail)
    anon.update(["tor"])
    assert "ca-certificates" in anon.status()["tor"]["error"]
    monkeypatch.setattr(anon, "_fetch", lambda url: "\n".join(f"198.51.{i // 256}.{i % 256}" for i in range(200)))
    anon.update(["tor"])
    assert "error" not in anon.status()["tor"]  # cleared by the next successful download


@pytest.mark.skipif(os.geteuid() == 0, reason="root may write anything")
def test_bundle_writable_by_others_is_skipped(tmp_path):
    good = SYSTEM_BUNDLE or util._certifi_bundle()
    if not good:
        pytest.skip("no CA bundle on this machine")
    ww = tmp_path / "ww.pem"
    shutil.copyfile(good, ww)
    ww.chmod(0o666)
    link = tmp_path / "link.pem"
    link.symlink_to(ww)
    assert "writable" in util._bundle_problem(str(link))  # symlinks are followed
    _, source = util.tls_context((str(link), str(ww)))
    assert source in ("Python defaults only", util._certifi_bundle())
    ww.chmod(0o644)
    assert util._bundle_problem(str(link)) is None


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


OPENSSL = shutil.which("openssl")


def make_pki(d) -> tuple:
    """A test CA and a leaf for "localhost" (with the key identifiers Python 3.13+ requires)."""
    ca_key, ca, key, csr, leaf, ext = (str(d / n) for n in ("ca.key", "ca.pem", "leaf.key", "leaf.csr", "leaf.pem", "ext"))
    run = functools.partial(subprocess.run, check=True, capture_output=True, timeout=60)
    run([OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key, "-out", ca, "-days", "2",
         "-subj", "/CN=OpenWAF test CA", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-addext", "subjectKeyIdentifier=hash"])  # fmt: skip
    run([OPENSSL, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", csr, "-subj", "/CN=localhost"])
    with open(ext, "w") as f:
        f.write("subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
                "authorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")  # fmt: skip
    run([OPENSSL, "x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key, "-CAcreateserial", "-out", leaf,
         "-days", "2", "-extfile", ext])  # fmt: skip
    return ca, leaf, key


def handshake(tmp_path, host: str, system: str, certifi: str) -> str:
    """http_get against a local TLS server (CA made at test time) in the reporter's setup (default CA file missing,
    default CA directory empty). `system` / `certifi` are code expressions for the system bundles and the certifi
    bundle, with `ca` = the test CA file. Returns "OK <body> <bundle used>" or "FAIL ..."."""
    ca, leaf, key = make_pki(tmp_path)
    handler = type(
        "H",
        (http.server.BaseHTTPRequestHandler,),
        {
            "do_GET": lambda s: (s.send_response(200), s.end_headers(), s.wfile.write(b"hello")),
            "log_message": lambda *a: None,
        },
    )
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    sctx.load_cert_chain(leaf, key)
    srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    empty = tmp_path / "certs"
    empty.mkdir()
    env = {"SSL_CERT_FILE": str(tmp_path / "missing.pem"), "SSL_CERT_DIR": str(empty)}
    code = f"""
        from openwaf import util
        ca = {ca!r}
        util.SYSTEM_CA_BUNDLES = {system}
        util._certifi_bundle = lambda: {certifi}
        try:
            body = util.http_get("https://{host}:{srv.server_address[1]}/", timeout=20)[0].decode()
            print("OK", body, util.tls_source())
        except Exception as e:
            print("FAIL", type(e).__name__, e)
    """
    try:
        return _run(code, env)
    finally:
        srv.shutdown()


@pytest.mark.skipif(OPENSSL is None, reason="needs the openssl command")
@pytest.mark.parametrize("host,want", [("localhost", "OK hello"), ("127.0.0.1", "FAIL")])
def test_handshake_in_the_reporter_setup(tmp_path, host, want):
    """The test CA only in the "system bundle": fails with OpenWAF 1.7.0 (CERTIFICATE_VERIFY_FAILED); a certificate
    for another name is still refused."""
    out = handshake(tmp_path, host, "(ca,)", "None")
    assert out.startswith(want), out
    if want == "FAIL":
        assert "host name" in out  # its own hint, not "install ca-certificates"


@pytest.mark.skipif(OPENSSL is None, reason="needs the openssl command")
@pytest.mark.parametrize("bad", ["corrupt", pytest.param("world-writable", marks=pytest.mark.skipif(
    os.geteuid() == 0, reason="root may write anything"))])  # fmt: skip
def test_certifi_when_the_system_bundle_cannot_be_used(tmp_path, bad):
    """A system bundle that exists but is rejected (permissions) or does not load (corrupt): certifi is still tried."""
    sysb = tmp_path / "system.pem"
    if bad == "corrupt":
        sysb.write_text("-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----\n")
    else:
        sysb.write_text("")  # filled with the test CA below (the CA exists only inside handshake())
    system = repr((str(sysb),))
    if bad == "world-writable":
        # the rejected bundle holds the CA as well: only the permission check may keep it out
        system = (
            f"(__import__('shutil').copyfile(ca, {str(sysb)!r}), __import__('os').chmod({str(sysb)!r}, 0o666), {str(sysb)!r})[2:]"
        )
    out = handshake(tmp_path, "localhost", system, "ca")
    assert out.startswith("OK hello"), out
    assert out.split()[-1] == str(tmp_path / "ca.pem")  # the certifi bundle, not the system one
