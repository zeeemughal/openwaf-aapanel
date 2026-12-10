# SPDX-License-Identifier: Apache-2.0
"""Tiny structural checker for generated ModSecurity config (the real check is `httpd -t` in CI)."""

import re

from openwaf.ids import ENGINE_IDS, range_of

ID_RE = re.compile(r"\bid:(\d+)")


def _unescaped_quotes(line):
    n, i = 0, 0
    while i < len(line):
        if line[i] == "\\":
            i += 2
            continue
        if line[i] == '"':
            n += 1
        i += 1
    return n


def lint(files):
    """Return a list of problems across {name: text} (empty = OK)."""
    problems, ids = [], {}
    for name, text in files.items():
        if not name.endswith(".conf"):
            continue
        expect_chain = False
        for no, line in enumerate(text.splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            where = f"{name}:{no}"
            if _unescaped_quotes(s) % 2:
                problems.append(where + " unbalanced quotes: " + s[:120])
            is_rule = s.startswith("SecRule ") or s.startswith("SecAction ")
            if expect_chain and not s.startswith("SecRule "):
                problems.append(where + " chain not continued")
            if (
                is_rule
                and not expect_chain
                and re.search(r"[\",]chain[\",]", s)
                and re.search(r"\b(ctl|setvar|setenv|expirevar|initcol):", s)
            ):
                # ModSecurity runs these as soon as the FIRST rule of a chain matches - they belong on the last line
                problems.append(where + " side effect (ctl/setvar/setenv/...) on a chain starter: " + s[:100])
            if is_rule:
                m = ID_RE.search(s)
                if not expect_chain:
                    if not m:
                        problems.append(where + " rule without id")
                    else:
                        i = int(m.group(1))
                        if name == "pre.conf" and range_of(i) is None:
                            problems.append(f"{where} id {i} is not in a range of openwaf/ids.py")
                        if name == "main.conf" and not ENGINE_IDS[0] <= i <= ENGINE_IDS[1]:
                            problems.append(f"{where} id {i} is not an engine id")
                        if m.group(1) in ids:
                            problems.append(where + f" duplicate id {m.group(1)} (also {ids[m.group(1)]})")
                        ids[m.group(1)] = where
                elif m:
                    problems.append(where + " id inside a chained rule")
                expect_chain = bool(re.search(r"[\",]chain[\",]", s))
        if expect_chain:
            problems.append(name + " ends inside a chain")
    return problems
