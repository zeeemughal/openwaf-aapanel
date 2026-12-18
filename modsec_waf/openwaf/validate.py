# SPDX-License-Identifier: Apache-2.0
"""Input validation for everything that ends up in Apache/ModSecurity configuration."""

from __future__ import annotations

import re

from .ids import PLUGIN_ID_RANGES, RESERVED_ID_RANGES  # noqa: F401 - RESERVED_ID_RANGES is part of this module's API
from .util import norm_path

TARGET_RE = re.compile(
    r"^(ARGS|ARGS_GET|ARGS_POST|ARGS_NAMES|ARGS_GET_NAMES|ARGS_POST_NAMES|REQUEST_COOKIES|REQUEST_COOKIES_NAMES|"
    r"REQUEST_HEADERS|REQUEST_HEADERS_NAMES|REQUEST_BODY|XML|FILES|FILES_NAMES|REQUEST_URI|REQUEST_FILENAME|"
    r"REQUEST_BASENAME|QUERY_STRING|REQUEST_LINE|TX)(:[A-Za-z0-9_\-\.\[\]/@]{1,128})?$"
)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
RULES_RE = re.compile(r"^(\d{1,9}(-\d{1,9})?)$")
TAG_RE = re.compile(r"^tag:[A-Za-z0-9_\-/\.]{1,100}$")
PATH_SAFE_RE = re.compile(r"^/[A-Za-z0-9_\-\./~%+=:@!,;()*]{0,500}$")
DOMAIN_RE = re.compile(r"^[a-z0-9*]([a-z0-9\-\.*]{0,250})$")
RATE_NAME_RE = re.compile(r"^[A-Za-z0-9 _\-\.()/]{1,60}$")
COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
RATE_WINDOWS = (10, 30, 60, 120, 300, 600)
RATE_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")

# Custom rules: an ALLOWLIST of plain rule directives (Apache directive names are case-insensitive). Anything else -
# Include, LoadModule, CustomLog "|cmd", <If...> sections, engine/log settings - is refused.
CUSTOM_DIRECTIVES = {
    d.lower(): d
    for d in (
        "SecRule",
        "SecAction",
        "SecMarker",
        "SecRuleRemoveById",
        "SecRuleRemoveByTag",
        "SecRuleRemoveByMsg",
        "SecRuleUpdateTargetById",
        "SecRuleUpdateTargetByTag",
        "SecRuleUpdateActionById",
    )
}
DIRECTIVE_LIKE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# actions / operators that run programs or proxy requests
CUSTOM_FORBIDDEN_RE = re.compile(r"(?:^|[\s,\"'])(?:exec|proxy)\s*:|@inspectFile\b", re.I)
CTL_REMOVE_RE = re.compile(
    r"ctl\s*:\s*(ruleRemoveById|ruleRemoveTargetById|ruleRemoveByTag|ruleRemoveByMsg|ruleRemoveTargetByTag"
    r"|ruleRemoveTargetByMsg)\s*=\s*([^;,\"']+)",
    re.I,
)
PLUGIN_TAG_SAMPLES = ("modsec_waf", "modsec_waf/ip-block", "modsec_waf/ratelimit", "modsec_waf/access", "modsec_waf/country")
PLUGIN_MSG_SAMPLES = (
    "Rate limit exceeded [x]: more than 10 requests in 60 s",
    "Access rule [x]: IP blocked",
    "Country blocked (global rule)",
    "Country not in allow list (site rule)",
    "Direct IP access: no Host header",
    "IP address in block list",
    "Anonymous network: Tor exit node",
    "Failed to parse request body.",
)


def check_url(url: str, match: str | None, site: str | None = None, known_sites: dict | None = None) -> str | None:
    """Return an error string, or None if (url, match, site) is acceptable."""
    if match not in ("prefix", "exact", "regex"):
        return "Invalid match type"
    if match == "regex":
        if not url or len(url) > 300 or '"' in url or CONTROL_RE.search(url):
            return "Invalid regular expression (no quotes or control characters)"
        try:
            re.compile(url)
        except re.error as e:
            return f"Invalid regular expression: {e}"
    elif not PATH_SAFE_RE.match(url or ""):
        return "The path must start with / and contain only URL-safe characters"
    elif CONTROL_RE.search(norm_path(url)):
        # the path is compared after URL-decoding: %0a / %0d / %00 would end up as control characters in the rule
        return "The path must not contain encoded control characters (%00-%1f, %7f)"
    if site and known_sites is not None and site not in known_sites:
        return "Unknown site"
    return None


def parse_rules(raw: str | None) -> tuple:
    """'942100, 942100-942999, tag:attack-sqli' -> (list, None) or (None, error)."""
    items = [x.strip() for x in re.split(r"[\s,]+", raw or "") if x.strip()]
    if not items:
        return None, "Enter at least one rule ID, range (942100-942999) or tag:attack-sqli"
    for x in items:
        if not (RULES_RE.match(x) or TAG_RE.match(x)):
            return None, "Invalid rule: " + x
    return items, None


def check_target(target: str | None) -> str | None:
    if target and not TARGET_RE.match(target):
        return "Invalid target. Examples: ARGS:comment, REQUEST_COOKIES:session, ARGS_NAMES"
    return None


def apache_lines(body: str) -> list:
    """Split config text into logical lines exactly like Apache's ap_cfg_getline() (httpd server/util.c).

    A physical line continues when the character right before its "\\n" (or "\\r\\n") is a backslash: that backslash
    and the line break are removed and the next physical line is appended as is. Nothing else continues a line - not a
    backslash followed by a space or tab, not a backslash at the very end of the text. Leading and trailing whitespace
    is then stripped. Returns [(first physical line number, text)]."""
    out, cur, start = [], None, 1
    phys = body.split("\n")
    for no, line in enumerate(phys, 1):
        has_newline = no < len(phys)
        if cur is None:
            cur, start = "", no
        if has_newline:
            core = line[:-1] if line.endswith("\r") else line
            if core.endswith("\\"):
                cur += core[:-1]
                continue
        cur += line
        out.append((start, cur.strip(" \t\r\n\v\f")))
        cur = None
    return out


def _parse_id_list(text):
    """'942100 "4100001-4100005" 1,2' -> [(lo, hi), ...] or None if something is not an id / range."""
    out = []
    for tok in re.split(r"[\s,]+", text.replace('"', " ").replace("'", " ").strip()):
        if not tok:
            continue
        m = re.match(r"^(\d{1,10})(?:-(\d{1,10}))?$", tok)
        if not m:
            return None
        lo = int(m.group(1))
        out.append((lo, int(m.group(2) or lo)))
    return out


def _touches_plugin_ids(ranges):
    return any(lo <= p_hi and hi >= p_lo for lo, hi in ranges for p_lo, p_hi in PLUGIN_ID_RANGES)


def _matches_any(pattern, samples):
    """Would SecRuleRemoveByTag/ByMsg (a regular expression) hit one of the samples?"""
    pattern = pattern.strip().strip("\"'")
    try:
        rx = re.compile(pattern, re.I)
    except re.error:
        return True  # cannot tell: refuse
    return any(rx.search(s) for s in samples)


def _check_custom_line(text):
    """Error string for one logical line of custom rules, or None."""
    directive, _, rest = text.partition(" ")
    if "\t" in directive:
        directive, _, more = directive.partition("\t")
        rest = more + " " + rest
    key = directive.lower()
    if key not in CUSTOM_DIRECTIVES:
        return f"'{directive[:40]}' is not allowed - only {', '.join(sorted(CUSTOM_DIRECTIVES.values()))}"
    if CUSTOM_FORBIDDEN_RE.search(text):
        return "exec:, proxy: and @inspectFile are not allowed in custom rules"
    if key in ("secruleremovebyid", "secruleupdatetargetbyid", "secruleupdateactionbyid"):
        arg = rest.strip()
        ids = arg if key == "secruleremovebyid" else re.split(r"\s", arg, maxsplit=1)[0]
        ranges = _parse_id_list(ids)
        if ranges is None:
            return f"{directive}: expected rule ids or ranges"
        if _touches_plugin_ids(ranges):
            return f"{directive}: the plugin's own rules (4100000-4199999, 200000-200002) cannot be removed or changed here"
    if key in ("secruleremovebytag", "secruleupdatetargetbytag"):
        tag = rest.strip() if key == "secruleremovebytag" else (re.match(r'\s*("[^"]*"|\S+)', rest) or [None, ""])[1]
        if _matches_any(tag, PLUGIN_TAG_SAMPLES):
            return f"{directive}: this would affect the plugin's own rules (tag modsec_waf)"
    if key == "secruleremovebymsg" and _matches_any(rest, PLUGIN_MSG_SAMPLES):
        return f"{directive}: this would affect the plugin's own rules"
    for m in CTL_REMOVE_RE.finditer(text):
        what, val = m.group(1).lower(), m.group(2).split(";")[0]
        if "byid" in what or what == "ruleremovetargetbyid":
            ranges = _parse_id_list(val)
            if ranges is None or _touches_plugin_ids(ranges):
                return "ctl: the plugin's own rules (4100000-4199999, 200000-200002) cannot be removed here"
        elif "bytag" in what and _matches_any(val, PLUGIN_TAG_SAMPLES):
            return "ctl: this would remove the plugin's own rules (tag modsec_waf)"
        elif "bymsg" in what and _matches_any(val, PLUGIN_MSG_SAMPLES):
            return "ctl: this would remove the plugin's own rules"
    for m in re.finditer(r"\bid\s*:\s*'?(\d+)", text):
        i = int(m.group(1))
        if any(lo <= i <= hi for lo, hi in RESERVED_ID_RANGES):
            return (
                f"Rule id {i} is reserved (4100000-4199999 plugin, 900000-999999 CRS, 200000-200002 engine). "
                "Use 1-99999 or 1000000-3999999."
            )
    return None


def check_custom_rules(body: str) -> str | None:
    """Custom rules: only the rule directives in CUSTOM_DIRECTIVES, parsed like Apache parses them.

    Every logical line (continuations joined exactly like Apache) must be empty, a comment or an allowed directive,
    and - so that a difference in how lines are joined can never hide a directive - no physical line may start with
    '<' or with a bare word that is not an allowed directive (continuation lines of a rule start with an operator,
    a quote or an action such as `phase:2,`)."""
    if len(body) > 512 * 1024:
        return "Too large"
    bad = re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]|\r(?!\n)", body)
    if bad:
        return f"Control character {bad.group(0)!r} is not allowed"
    for no, text in apache_lines(body):
        if not text or text.startswith("#"):
            continue
        e = _check_custom_line(text)
        if e:
            return f"Line {no}: {e}"
    for no, line in enumerate(body.split("\n"), 1):
        s = line.strip(" \t\r")
        if not s or s.startswith("#"):
            continue
        token = s.split()[0].strip("\"'")
        if s.startswith("<") or (DIRECTIVE_LIKE_RE.match(token) and token.lower() not in CUSTOM_DIRECTIVES):
            return f"Line {no}: '{token[:40]}' is not allowed (each line must be a rule directive, a comment or a continuation)"
    return None


RATE_COLLECTION_USE_RE = re.compile(r"\b(?:initcol\s*:\s*resource\b|setrsc\s*:|setsid\s*:|setuid\s*:)", re.I)


def custom_rules_warning(body: str) -> str | None:
    """A warning (the rules are still saved) when custom rules open a collection the rate limits use: a collection is
    initialised once per request, so on requests a rate rule of that collection applies to, the custom init is ignored
    and the custom variables land in the plugin's per-client record (generator.RATE_INIT)."""
    if RATE_COLLECTION_USE_RE.search(body or ""):
        return (
            "Warning: setrsc / initcol:resource, setsid and setuid are used by the rate limits (per-client counters); on "
            "requests a rate rule applies to, yours are ignored. Use another collection (e.g. ip) for your own variables."
        )
    return None


ACCESS_ACTIONS = ("only", "block", "trust")


def parse_ips(raw: str | None, limit: int = 1000) -> tuple:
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
