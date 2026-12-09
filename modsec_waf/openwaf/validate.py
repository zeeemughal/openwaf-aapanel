# SPDX-License-Identifier: Apache-2.0
"""Input validation for everything that ends up in Apache/ModSecurity configuration."""

import re

TARGET_RE = re.compile(
    r"^(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|"
    r"REQUEST_HEADERS|REQUEST_HEADERS_NAMES|REQUEST_BODY|XML|FILES|FILES_NAMES|REQUEST_URI|REQUEST_FILENAME|"
    r"REQUEST_BASENAME|QUERY_STRING|REQUEST_LINE|TX)(:[A-Za-z0-9_\-\.\[\]/@]{1,128})?$"
)
RULES_RE = re.compile(r"^(\d{1,9}(-\d{1,9})?)$")
TAG_RE = re.compile(r"^tag:[A-Za-z0-9_\-/\.]{1,100}$")
PATH_SAFE_RE = re.compile(r"^/[A-Za-z0-9_\-\./~%+=:@!,;()*]{0,500}$")
DOMAIN_RE = re.compile(r"^[a-z0-9*]([a-z0-9\-\.*]{0,250})$")
RATE_NAME_RE = re.compile(r"^[A-Za-z0-9 _\-\.()/]{1,60}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
RATE_WINDOWS = (10, 30, 60, 120, 300, 600)
RATE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
RESERVED_ID_RANGES = ((4100000, 4199999), (900000, 999999), (200000, 200002))
FORBIDDEN_CUSTOM_RE = re.compile(
    r"^\s*(Include|IncludeOptional|LoadModule|SecAuditLog\w*|SecDataDir|SecTmpDir|SecUploadDir|SecDebugLog\w*|SecRuleEngine)\b",
    re.M | re.I,
)


def check_url(url, match, site=None, known_sites=None):
    """Return an error string, or None if (url, match, site) is acceptable."""
    if match not in ("prefix", "exact", "regex"):
        return "Invalid match type"
    if match == "regex":
        if not url or len(url) > 300 or re.search(r"[\"\r\n]", url):
            return "Invalid regular expression"
        try:
            re.compile(url)
        except re.error as e:
            return "Invalid regular expression: {}".format(e)
    elif not PATH_SAFE_RE.match(url or ""):
        return "The path must start with / and contain only URL-safe characters"
    if site and known_sites is not None and site not in known_sites:
        return "Unknown site"
    return None


def parse_rules(raw):
    """'942100, 942100-942999, tag:attack-sqli' -> (list, None) or (None, error)."""
    items = [x.strip() for x in re.split(r"[\s,]+", raw or "") if x.strip()]
    if not items:
        return None, "Enter at least one rule ID, range (942100-942999) or tag:attack-sqli"
    for x in items:
        if not (RULES_RE.match(x) or TAG_RE.match(x)):
            return None, "Invalid rule: " + x
    return items, None


def check_target(target):
    if target and not TARGET_RE.match(target):
        return "Invalid target. Examples: ARGS:comment, REQUEST_COOKIES:session, ARGS_NAMES"
    return None


def check_custom_rules(body):
    if len(body) > 512 * 1024:
        return "Too large"
    for m in re.finditer(r"\bid\s*:\s*'?(\d+)", body):
        i = int(m.group(1))
        for lo, hi in RESERVED_ID_RANGES:
            if lo <= i <= hi:
                return (
                    "Rule id {} is reserved (4100000-4199999 plugin, 900000-999999 CRS, 200000-200002 engine). "
                    "Use 1-99999 or 1000000-3999999.".format(i)
                )
    if FORBIDDEN_CUSTOM_RE.search(body):
        return "Include/LoadModule and engine/log path directives are not allowed in custom rules"
    return None


ACCESS_ACTIONS = ("only", "block", "trust")


def parse_ips(raw, limit=1000):
    """'1.2.3.4, 10.0.0.0/8 ...' -> (normalised list, invalid list)."""
    from .util import norm_ip

    good, bad = [], []
    for x in re.split(r"[\s,;]+", raw or ""):
        if not x:
            continue
        n = norm_ip(x)
        if n:
            if n not in good:
                good.append(n)
        else:
            bad.append(x)
    return good[:limit], bad
