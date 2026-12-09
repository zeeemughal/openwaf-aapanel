# SPDX-License-Identifier: Apache-2.0
import pytest

from openwaf import validate as V
from openwaf.util import esc, norm_ip, to_bool, to_int


@pytest.mark.parametrize(
    "raw,want",
    [
        ("1.2.3.4", "1.2.3.4"),
        ("1.2.3.4/32", "1.2.3.4"),  # /32 lines stop Apache with @ipMatchFromFile
        ("10.0.0.7/8", "10.0.0.0/8"),
        ("2001:db8::1/128", "2001:db8::1"),
        ("2001:db8::/32", "2001:db8::/32"),
        (" 192.0.2.1 ", "192.0.2.1"),
    ],
)
def test_norm_ip_ok(raw, want):
    assert norm_ip(raw) == want


@pytest.mark.parametrize("raw", ["", "999.1.1.1", "1.2.3", "abc", '1.2.3.4"', "1.2.3.4/33"])
def test_norm_ip_bad(raw):
    assert norm_ip(raw) is None


def test_esc_quotes_cannot_break_out():
    assert esc("a\"b'c\\d") == "a\\\"b\\'c\\\\d"


def test_to_int_and_bool():
    assert to_int("12", 0) == 12 and to_int("x", 5) == 5 and to_int("2", 0, lo=10) == 10 and to_int("99", 0, hi=50) == 50
    assert to_bool("1") and to_bool("on") and not to_bool("0") and not to_bool(None)


@pytest.mark.parametrize(
    "url,match,ok",
    [
        ("/admin/", "prefix", True),
        ("/a.php", "exact", True),
        ("^/api/v[0-9]+/", "regex", True),
        ("admin", "prefix", False),
        ('/x" "id:1', "prefix", False),
        ("/x\nSecRule", "prefix", False),
        ('^/a"', "regex", False),
        ("^/(", "regex", False),
        ("/a", "weird", False),
    ],
)
def test_check_url(url, match, ok):
    assert (V.check_url(url, match) is None) == ok


def test_check_url_site():
    assert V.check_url("/a", "prefix", "x.org", {"y.org": {}}) == "Unknown site"
    assert V.check_url("/a", "prefix", "y.org", {"y.org": {}}) is None


def test_parse_rules():
    assert V.parse_rules("942100, 942100-942999 tag:attack-sqli") == (["942100", "942100-942999", "tag:attack-sqli"], None)
    assert V.parse_rules("")[0] is None
    assert V.parse_rules('942100"')[0] is None
    assert V.parse_rules("tag:bad tag")[0] is None


@pytest.mark.parametrize(
    "t,ok",
    [
        ("ARGS:comment", True),
        ("REQUEST_COOKIES:session", True),
        ("ARGS_NAMES", True),
        ("ARGS:a b", False),
        ('ARGS:x"', False),
        ("ENV:PATH", False),
    ],
)
def test_check_target(t, ok):
    assert (V.check_target(t) is None) == ok


@pytest.mark.parametrize(
    "body,ok",
    [
        ('SecRule ARGS "@contains x" "id:10001,phase:2,deny"', True),
        ('SecRule ARGS "@contains x" "id:4100005,phase:2,deny"', False),
        ('SecRule ARGS "@contains x" "id:942100,phase:2,deny"', False),
        ("Include /etc/passwd", False),
        ("  SecAuditLog /tmp/x", False),
        ("SecRuleEngine Off", False),
    ],
)
def test_check_custom_rules(body, ok):
    assert (V.check_custom_rules(body) is None) == ok
