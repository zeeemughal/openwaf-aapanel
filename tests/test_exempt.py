# SPDX-License-Identifier: Apache-2.0
"""Shared exempt paths (network_exempt_paths): one setting for the country, Tor / VPN / datacenter and direct-IP
rules. The skip must jump only those rule blocks, and path tricks must not widen it (the 1.5.x bypasses)."""

import re

import pytest

from openwaf import config, exempt, generator, ids
from openwaf.util import norm_path
from modsec_lint import lint

FAMILIES = {  # rule family -> (id of its exempt skip, its END marker, id ranges allowed between the two)
    "direct_ip": (4100121, "MODSEC_WAF_DIRECTIP_END", {"direct_ip"}),
    "country": (
        4105001,
        "MODSEC_WAF_COUNTRY_END",
        {"country_exempt", "country_sites", "country_skip", "country_lists", "country_global"},
    ),
    "anon": (4107001, "MODSEC_WAF_ANON_END", {"anon_skip", "anon"}),
}
ANON_FILES = {k: f"/www/server/modsec_waf/anon/{k}.txt" for k in ("tor", "vpn", "datacenter", "crawlers", "relay")}


def everything_on(paths=None):
    cfg = config.defaults()
    cfg.update(
        enabled=True,
        mode="block",
        ip_block=[{"ip": "203.0.113.9"}],
        url_allow=[{"id": "u1", "url": "/healthz", "match": "prefix", "site": ""}],
        country={"mode": "allow", "list": ["GB"]},
        access_rules=[
            {
                "id": "a",
                "name": "Admin",
                "enabled": True,
                "site": "",
                "path": "/wp-admin/",
                "match": "prefix",
                "ips": ["192.0.2.1"],
                "action": "only",
                "status": 403,
            }
        ],
    )
    cfg["rate_rules"][0]["enabled"] = True
    cfg["anon"]["categories"] = {"tor": "block", "vpn": "block", "datacenter": "block"}
    if paths is not None:
        cfg["network_exempt_paths"] = paths
    return cfg


def generated(cfg, sites, ctx):
    files = generator.generate(cfg, sites, dict(ctx, anon_files=ANON_FILES))
    assert lint(files) == []
    return files["pre.conf"]


def path_rx(pre):
    """(operand regex as PCRE sees it, actions) of the one exempt-path match (rule 4100011, before all families)."""
    line = next(ln for ln in pre.splitlines() if "id:4100011," in ln)
    m = re.match(r'SecRule REQUEST_FILENAME "@rx (.*)" "(.*)"$', line)
    assert m, line
    return m.group(1).replace("\\\\", "\\"), m.group(2)


def test_one_setting_drives_all_three_families(sites, ctx):
    pre = generated(everything_on(["/.well-known/", "/hooks/stripe"]), sites, ctx)
    op, acts = path_rx(pre)
    assert op == "^(?!.*[\\\\;])(?:\\/\\.well-known\\/|\\/hooks\\/stripe(?:/|$))"
    assert "t:none,t:urlDecodeUni,t:normalizePath," in acts and "t:lowercase" not in acts  # decoded, case-sensitive
    lines = pre.splitlines()
    k = next(i for i, ln in enumerate(lines) if "id:4100011," in ln)
    # ... and only a plain validation fetch: GET/HEAD, no "?" at all, no body
    assert lines[k + 1].strip() == 'SecRule REQUEST_METHOD "@rx ^(?:GET|HEAD)$" "t:none,chain"'
    assert lines[k + 2].strip() == 'SecRule REQUEST_LINE "!@contains ?" "t:none,chain"'
    assert lines[k + 3].strip() == 'SecRule &REQUEST_HEADERS:Transfer-Encoding "@eq 0" "t:none,setvar:tx.modsec_waf_exempt=1"'
    cl = next(ln for ln in lines if "id:4100012," in ln)
    assert cl.startswith('SecRule REQUEST_HEADERS:Content-Length "!@rx ^0*$"') and "setvar:tx.modsec_waf_exempt=0" in cl
    assert lines.index(next(ln for ln in lines if "id:4100010," in ln)) < k  # reset first
    assert pre.index("id:4100012,") < pre.index("MODSEC_WAF_DIRECTIP_BEGIN")  # decided before every family
    for fam, (rid, end, _) in FAMILIES.items():
        line = next(ln for ln in lines if f"id:{rid}," in ln)
        assert line == f'SecRule TX:MODSEC_WAF_EXEMPT "@eq 1" "id:{rid},phase:1,t:none,pass,nolog,skipAfter:{end}"', fam
    assert "@beginsWith /.well-known/" not in pre  # nothing hard-coded any more


def test_skip_jumps_only_its_own_block(sites, ctx):
    """Between each exempt skip and its END marker there are only rules of that family: the IP block list, access
    rules, URL allowlist, rate limits, mode rules and OWASP rules are never skipped."""
    pre = generated(everything_on(), sites, ctx).splitlines()
    for fam, (rid, end, allowed) in FAMILIES.items():
        start = next(i for i, ln in enumerate(pre) if f"id:{rid}," in ln)
        stop = pre.index(f"SecMarker {end}")
        assert start < stop
        between = [int(i) for ln in pre[start:stop] for i in re.findall(r"\bid:(\d+)", ln)]
        assert between and {ids.range_of(i) for i in between} <= allowed, (fam, between)
        # the block starts right before the skip: nothing of another family runs inside it before the skip either
        begin = max(i for i, ln in enumerate(pre[:start]) if ln.startswith("SecMarker "))
        assert pre[begin] == "SecMarker " + end.replace("_END", "_BEGIN")
    text = "\n".join(pre)
    order = [
        "id:4100110",
        "MODSEC_WAF_COUNTRY_BEGIN",
        "MODSEC_WAF_COUNTRY_END",
        "MODSEC_WAF_ANON_BEGIN",
        "MODSEC_WAF_ANON_END",
        "MODSEC_WAF_RATE_BEGIN",
    ]
    assert [text.index(x) for x in order] == sorted(text.index(x) for x in order)  # IP block list before, rates after
    assert text.index("MODSEC_WAF_DIRECTIP_END") < text.index("id:4102001") < text.index("id:4100110")


def test_empty_list_means_no_skip(sites, ctx):
    pre = generated(everything_on([]), sites, ctx)
    for rid, _end, _ in FAMILIES.values():
        assert f"id:{rid}," not in pre or "REQUEST_FILENAME" not in next(ln for ln in pre.splitlines() if f"id:{rid}," in ln)
    assert "MODSEC_WAF_DIRECTIP_END" in pre and "id:4100123" in pre  # the rules themselves are still there


# raw request path (as sent, --path-as-is) -> exempt with ["/.well-known/"]? These are the 1.5.x bypass shapes.
CONFUSION = [
    ("/.well-known/acme-challenge/tok", True),
    ("/.well-known/pki-validation/x.txt", True),
    ("/.well-known/../wp-login.php", False),
    ("/.well-known/%2e%2e/wp-login.php", False),
    ("/.well-known/%2E%2E/wp-login.php", False),
    ("/.well-known/.%2e/wp-login.php", False),
    ("/.well-known/./../wp-login.php", False),
    ("/.well-known%2f..%2fwp-login.php", False),  # Apache refuses %2f anyway (AllowEncodedSlashes Off)
    ("/.well-known/acme-challenge/%2e%2e/%2e%2e/wp-login.php", False),
    ("/.well-known;/../wp-login.php", False),
    ("/wp-login.php;/.well-known/", False),
    ("/wp-login.php?/.well-known/", False),
    ("/.WELL-KNOWN/acme-challenge/tok", False),  # case: an exemption is never widened
    ("/.Well-Known/acme-challenge/tok", False),
    ("/.well-known", False),  # the entry is "/.well-known/" (a directory)
    ("/.well-knownx/a", False),
    ("/.well-known-x/acme-challenge/tok", False),
    ("/x/.well-known/acme-challenge/tok", False),  # anchored at the start
    # these are covered, and harmless: the decoded / normalised path really is below /.well-known/ for Apache too
    ("//.well-known/acme-challenge/tok", True),
    ("/%2ewell-known/acme-challenge/tok", True),
    ("/.well-known/acme-challenge/tok;a=b", False),  # ";" path parameters: never exempt (Tomcat/Jetty back ends)
    ("/.well-known/a/../acme-challenge/tok", True),
    # a backslash is no separator for normalizePath or Apache on Linux, but may be for a back end: never exempt
    ("/.well-known/..\\wp-login.php", False),
    ("/.well-known/..%5cwp-login.php", False),
    ("/.well-known/acme-challenge/a\\b", False),
]


@pytest.mark.parametrize("raw,want", CONFUSION)
def test_path_confusion(raw, want, sites, ctx):
    """The one path match all three families use (their skips only read tx.modsec_waf_exempt)."""
    op, _acts = path_rx(generated(everything_on(["/.well-known/"]), sites, ctx))
    # PATH_TF = t:urlDecodeUni,t:normalizePath: ModSecurity compares the decoded, normalised path (REQUEST_FILENAME
    # has no query string); its PCRE runs with DOTALL
    seen = norm_path(raw.split("?", 1)[0])
    assert bool(re.match(op, seen, re.DOTALL)) is want, (raw, seen)
    assert exempt.covers(["/.well-known/"], raw.split("?", 1)[0]) is want
    assert exempt.applies(["/.well-known/"], "GET", raw) is (want and "?" not in raw)


@pytest.mark.parametrize(
    "method,uri,headers,want",
    [
        ("GET", "/.well-known/acme-challenge/tok", {}, True),
        ("HEAD", "/.well-known/acme-challenge/tok", {}, True),
        ("GET", "/.well-known/acme-challenge/tok", {"Content-Length": "0"}, True),
        ("GET", "/.well-known/x?rest_route=/wp/v2/users", {}, False),  # a front controller would route this
        ("GET", "/.well-known/acme-challenge/tok?a", {}, False),
        ("GET", "/.well-known/acme-challenge/tok?", {}, False),  # even an empty query
        ("POST", "/.well-known/x", {"Content-Length": "5"}, False),
        ("POST", "/.well-known/x", {}, False),
        ("PUT", "/.well-known/x", {}, False),
        ("OPTIONS", "/.well-known/x", {}, False),
        ("get", "/.well-known/x", {}, False),
        ("GET", "/.well-known/x", {"Content-Length": "12"}, False),  # a GET with a body
        ("GET", "/.well-known/x", {"Transfer-Encoding": "chunked"}, False),
        ("GET", "/.well-known/x%0a%5c", {}, False),  # DOTALL: a newline does not hide the backslash
    ],
)
def test_only_plain_validation_fetches_are_exempt(method, uri, headers, want):
    assert exempt.applies(["/.well-known/"], method, uri, headers) is want


@pytest.mark.parametrize(
    "entry,raw,want",
    [
        ("/.well-known", "/.well-known", True),  # an entry without / covers itself ...
        ("/.well-known", "/.well-known/acme-challenge/tok", True),  # ... and what is below it ...
        ("/.well-known", "/.well-knownx", False),  # ... as a whole segment only
        ("/.well-known", "/.well-known.php", False),
        ("/.well-known", "/.well-known/../wp-login.php", False),
        ("/hooks/stripe", "/hooks/stripe", True),
        ("/hooks/stripe", "/hooks/stripe2", False),
        ("/.well-known/acme-challenge/", "/.well-known/acme-challenge/tok", True),
        ("/.well-known/acme-challenge/", "/.well-known/pki-validation/x", False),
    ],
)
def test_segment_boundary(entry, raw, want):
    assert exempt.covers([entry], raw) is want


def test_check_validates_input():
    assert exempt.check("/.well-known/\n\n /hooks/x \n/.well-known/") == (["/.well-known/", "/hooks/x"], None)
    assert exempt.check("")[0] == [] and exempt.check("")[1] is None
    for bad in ["/", "well-known", "/a b", '/a"b', "/x/../y", "/x//y", "/%2e%2e/", "/a+b", "/./a", "/a\\b", "/a;b"]:
        lst, e = exempt.check(bad)
        assert e and lst == [], bad
    assert "At most" in exempt.check("\n".join(f"/p{i}/" for i in range(exempt.MAX + 1)))[1]


def warn(cfg, sites):
    return exempt.acme_warning(cfg, sites)


def test_acme_warning(sites):
    cfg = config.defaults()
    cfg["block_direct_ip"] = False
    assert warn(cfg, sites) is None  # nothing blocks
    cfg["network_exempt_paths"] = []
    assert warn(cfg, sites) is None
    cfg["anon"]["categories"]["datacenter"] = "monitor"
    assert warn(cfg, sites) is None  # monitor does not block
    cfg["anon"]["categories"]["datacenter"] = "block"
    w = warn(cfg, sites)
    assert w and "Datacenter = Block" in w and "/.well-known/acme-challenge/" in w
    cfg["anon"]["paths"] = ["/wp-login.php"]
    assert warn(cfg, sites) is None  # VPN & Datacenter only on the login: validators are not affected
    cfg["anon"]["paths"] = []
    cfg["network_exempt_paths"] = ["/.well-known/acme-challenge/"]
    assert warn(cfg, sites) is None
    cfg["network_exempt_paths"] = ["/.well-known/pki-validation/"]
    assert warn(cfg, sites)
    cfg["url_allow"] = [{"id": "u", "url": "/.well-known/", "match": "prefix", "site": ""}]
    assert warn(cfg, sites) is None  # the URL allowlist runs before the network rules and lets them through
    cfg["block_direct_ip"] = True
    w = warn(cfg, sites)  # ... but after direct-IP blocking: IP-address certificates still fail
    assert w and w.startswith("Let's Encrypt renewals of IP-address certificates") and "direct IP blocking" in w
    cfg["url_allow"] = [{"id": "u", "url": "/.well-known/acme-challenge/token", "match": "exact", "site": ""}]
    cfg["block_direct_ip"] = False
    assert warn(cfg, sites)  # an exact entry never covers the validator's random token
    cfg["url_allow"] = []
    cfg["anon"]["exempt_sites"] = sorted(sites)  # every site exempt from VPN & Datacenter:
    w = warn(cfg, sites)  # no domain warning, but a bare-IP request matches no site
    assert w.startswith("Let's Encrypt renewals of IP-address certificates") and "Datacenter = Block" in w
    cfg["anon"]["exempt_sites"] = ["second.example.org"]
    assert warn(cfg, sites).startswith("Let's Encrypt renewals will fail:")  # waftest is not exempt
    cfg["anon"]["exempt_sites"] = []
    cfg["anon"]["categories"]["datacenter"] = "off"
    cfg["block_direct_ip"] = True
    w = warn(cfg, sites)  # only direct-IP blocking: domain validation (Host = domain) is not affected
    assert w.startswith("Let's Encrypt renewals of IP-address certificates") and "Domain certificates are not" in w
    cfg["block_direct_ip"] = False
    cfg["country"] = {"mode": "allow", "list": ["GB"]}
    assert "country rules" in warn(cfg, sites)
    cfg["country"] = {"mode": "off", "list": []}
    cfg["country_sites"] = {"second.example.org": {"setting": "own", "own_mode": "block", "own_list": ["CN"]}}
    w = warn(cfg, sites)
    assert "country rules" in w and w.startswith("Let's Encrypt renewals will fail:")  # a per-site rule counts too
    cfg["network_exempt_paths"] = list(exempt.DEFAULT)
    assert warn(cfg, sites) is None
    assert warn(config.defaults(), sites) is None  # new install: direct-IP blocking on, /.well-known/ exempt
