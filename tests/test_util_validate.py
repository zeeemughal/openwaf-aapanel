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


CRS_STYLE = """# block a parameter
SecRule ARGS:foo "@rx ^bar$" \\
    "id:10001,\\
    phase:2,\\
    deny,\\
    msg:'foo is bar',\\
    tag:'custom'"
SecRule REQUEST_URI "@beginsWith /x" "id:10002,phase:1,pass,nolog,chain"
    SecRule ARGS "@contains y" "t:none,setvar:tx.my=1"
secrule ARGS "@contains z" "id:10003,phase:2,deny"\r
SecMarker MY_END
SecRuleRemoveById 942100 920350-920360
SecRuleUpdateTargetById 942100 "!ARGS:comment"
SecRuleUpdateActionById 949110 "status:406"
SecRuleRemoveByTag attack-xss
SecRuleRemoveByMsg "SQL Injection Attack"
"""


@pytest.mark.parametrize(
    "body,ok",
    [
        ('SecRule ARGS "@contains x" "id:10001,phase:2,deny"', True),
        (CRS_STYLE, True),
        ("", True),
        ("# only a comment\n\n", True),
        ('SecRule ARGS "@contains x" "id:4100005,phase:2,deny"', False),
        ('SecRule ARGS "@contains x" "id:942100,phase:2,deny"', False),
        ("Include /etc/passwd", False),
        ("  SecAuditLog /tmp/x", False),
        ("SecRuleEngine Off", False),
        ("include /etc/passwd", False),  # directive names are case-insensitive
        ('CustomLog "|/bin/sh -c id" common', False),
        ('ErrorLog "|/bin/sh -c id"', False),
        ("<IfModule security2_module>\n</IfModule>", False),
        ("LoadModule x /tmp/x.so", False),
        ("Define X 1", False),
        # a comment ending in backslash + space does NOT continue in Apache: CustomLog is a directive of its own
        ('# harmless note \\ \nCustomLog "|/bin/sh -c id" common', False),
        # a comment ending in backslash does continue (Apache: part of the comment) - refused anyway
        ('# harmless note \\\nCustomLog "|/bin/sh -c id" common', False),
        ('# note \\\r\nCustomLog "|/bin/sh -c id" common', False),
        ('SecRule ARGS "x" "id:10001,phase:2,deny"\r\nCustomLog "|id" common', False),
        ('SecRule ARGS "x" "id:10001,deny" \\\n\n"CustomLog" "|id"', False),  # quoted directive name
        ('SecRule ARGS "@rx x" "i\\\nd:4100005,phase:2,deny"', False),  # id split across lines
        ('SecRule ARGS "x" "id:10001,phase:2,pass,exec:/tmp/x.sh"', False),
        ('SecRule FILES_TMPNAMES "@inspectFile /tmp/scan.sh" "id:10001,phase:2,deny"', False),
        ('SecRule ARGS "x" "id:10001,phase:2,proxy:http://192.0.2.1/"', False),
        ("SecRuleRemoveById 4100100", False),
        ("SecRuleRemoveById 4000000-4200000", False),  # a range overlapping the plugin's ids
        ('SecRuleRemoveById "942100 4100001"', False),
        ("SecRuleRemoveById 200002", False),
        ('SecRuleUpdateActionById 4100110 "pass"', False),
        ('SecRuleUpdateTargetById 4106005 "!REMOTE_ADDR"', False),
        ("SecRuleRemoveByTag modsec", False),
        ('SecRuleRemoveByMsg "Rate limit"', False),
        ('SecRule ARGS "x" "id:10001,phase:1,pass,ctl:ruleRemoveById=4100110"', False),
        ('SecRule ARGS "x" "id:10001,phase:1,pass,ctl:ruleRemoveByTag=modsec_waf"', False),
        ('SecRule ARGS "x" "id:10001,phase:1,pass,ctl:ruleRemoveById=942100"', True),
        ('SecRule ARGS "x" "id:10001,deny"\x00', False),
        ('SecRule ARGS "x"\x0b"id:10001,deny"', False),
        ('# comment\rCustomLog "|id" common', False),  # bare CR
    ],
)
def test_check_custom_rules(body, ok):
    assert (V.check_custom_rules(body) is None) == ok, V.check_custom_rules(body)


def test_apache_lines_matches_apache_continuation():
    """Checked against Apache 2.4.58 (apache2ctl -t): see the cases in the test above."""
    assert V.apache_lines("a \\\nb") == [(1, "a b")]
    assert V.apache_lines("a \\ \nb") == [(1, "a \\"), (2, "b")]  # backslash + space: no continuation
    assert V.apache_lines("a \\\\\nb") == [(1, "a \\b")]  # double backslash: continues, one is kept
    assert V.apache_lines("a \\\r\nb") == [(1, "a b")]
    assert V.apache_lines("a \\\r\r\nb") == [(1, "a \\"), (2, "b")]
    assert V.apache_lines("a \\\n\n b") == [(1, "a"), (3, "b")]  # the empty line ends it
    assert V.apache_lines("a \\") == [(1, "a \\")]  # at the very end: no continuation
