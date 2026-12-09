# SPDX-License-Identifier: Apache-2.0
"""The panel reserves or rewrites some POST parameter names; the UI must never send them to plugin methods.

action, s, name, a        reserved by /plugin?action=a&name=..&s=..
path, filename, sfile, dfile  rewritten by aaPanel (\\ -> /, // -> /, xssdecode) as if they were file paths
"""

import os
import re

FORBIDDEN = {"action", "s", "name", "a", "path", "filename", "sfile", "dfile"}
JS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "modsec_waf", "static", "js", "modsec_waf.js")


def test_api_calls_avoid_reserved_parameter_names():
    with open(JS) as f:
        src = f.read()
    calls = re.findall(r"api\('(\w+)',\s*\{(.*?)\}\s*,", src, re.S)
    assert len(calls) > 20
    bad = []
    for fn, body in calls:
        for key in re.findall(r"(?:^|[,{\s])(\w+)\s*:", body):
            if key in FORBIDDEN:
                bad.append(f"{fn}: {key}")
    assert bad == []
