# SPDX-License-Identifier: Apache-2.0
"""How much a downloaded IP list may change before the daily update holds it (ported from OpenWAF for Traefik 0.1.4).

The daily update applies downloads without review, so each one is compared with the list in use. A normal update
applies by itself; an update that changes far more than normal churn is HELD: the list in use is kept, the reason is
shown in the panel, and the next download is checked again (a normal one applies by itself). An admin can accept the
held list after looking at it (bound to its SHA-256).

Held (`change_problem`, `Guard.problem`):
- more than half of the entries added or removed (at least MIN_ENTRY_CHANGE), more than half of an IP version's
  addresses removed;
- more GROSS address space added than `added_space_allowed` (half the list, at least ADDED_SPACE_FLOOR, at most the cap
  of the AGE_CAPS row for the age of the list in use - frozen while an update is held);
- the rolling budget: compared with the accepted copy that was in use WINDOW_DAYS ago, less than the 30-day row;
- cooling-off: for COOLING_DAYS after a hold, less than HALF a day's allowance of the space the held updates added.

The age of the list in use (time since a download last confirmed it current) grows only with download failures of the
network (the source could not be reached); a download the source itself got wrong (too few entries, too wide ranges)
does not widen the allowance.
"""

from __future__ import annotations

import bisect
import contextlib
import gzip
import ipaddress
import json
import os
import time

DAY = 86400
MAX_CHANGE = 0.5
MIN_ENTRY_CHANGE = 20
ADDED_SPACE_FLOOR = {4: 2**16, 6: 2**84}  # a /16, a /44
# Calibrated on the X4BNet datacenter + VPN lists (Dec 2025 - Dec 2026, one download a day; IPv6 from 46 days):
# largest gross added space of the datacenter list over 1 / 7 / 30 / 37 / 90 days: IPv4 0.92 / 0.95 / 1.11 / 1.27 /
# 2.15 x /8; IPv6 0.51 / 0.74 / 1.56 / 1.71 x /24. Rows: (age up to, caps, multiple of the relative part).
AGE_CAPS = (
    (7 * DAY, {4: 2**24, 6: 2**105}, 1),  # up to a week: a /8, a /23
    (30 * DAY, {4: 2 * 2**24, 6: 2**106}, 2),  # up to a month: two /8s, a /22
    (float("inf"), {4: 3 * 2**24, 6: 2**107}, 3),  # older: three /8s, a /21
)
HARD_ADDED_SPACE_CAP = {4: 2**26, 6: 2**108}  # four /8s, a /20 - also when an admin accepts (unless beyond_hard_cap)
WINDOW_DAYS = 30
BUDGET_SLACK_DAYS = 7
COOLING_DAYS = 30
COOLING_SHARE = 0.5  # share of one day's allowance of the held space a list may hold while cooling off
MONITOR_HELD = ("tor", "vpn", "datacenter")  # lists whose held update monitor-mode rules may use (never exemptions)


# ---------------------------------------------------------------- address space


def intervals(entries, version: int) -> list:
    nets = [ipaddress.ip_network(e, strict=False) for e in entries]
    out: list = []
    for net in sorted(n for n in nets if n.version == version):
        first, last = int(net.network_address), int(net.broadcast_address)
        if out and first <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], last))
        else:
            out.append((first, last))
    return out


def size(spans: list) -> int:
    return sum(b - a + 1 for a, b in spans)


def overlap(a: list, b: list) -> int:
    total, i, j = 0, 0, 0
    while i < len(a) and j < len(b):
        low, high = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if low <= high:
            total += high - low + 1
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return total


def _covered(nets: list, by_version: dict) -> int:
    starts = {v: [a for a, _ in spans] for v, spans in by_version.items()}
    count = 0
    for entry in nets:
        net = ipaddress.ip_network(entry, strict=False)
        spans = by_version[net.version]
        i = bisect.bisect_right(starts[net.version], int(net.network_address)) - 1
        if i >= 0 and spans[i][1] >= int(net.broadcast_address):
            count += 1
    return count


def difference(a: list, b: list) -> list:
    """The parts of the merged, sorted intervals `a` that `b` does not cover."""
    out: list = []
    j = 0
    for first, last in a:
        start = first
        while j < len(b) and b[j][1] < start:
            j += 1
        k = j
        while k < len(b) and b[k][0] <= last:
            if b[k][0] > start:
                out.append((start, b[k][0] - 1))
            start = max(start, b[k][1] + 1)
            if start > last:
                break
            k += 1
        if start <= last:
            out.append((start, last))
    return out


def union(a: list, b: list) -> list:
    out: list = []
    for first, last in sorted([*a, *b]):
        if out and first <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], last))
        else:
            out.append((first, last))
    return out


def _widest_prefix(spans: list, version: int) -> int:
    bits = 32 if version == 4 else 128
    widest = bits
    for first, last in spans:
        while first <= last:
            block = 1 << min((first & -first).bit_length() - 1 if first else bits, (last - first + 1).bit_length() - 1)
            widest = min(widest, bits - block.bit_length() + 1)
            first += block
    return widest


def describe_space(count: int, version: int, prefix: int | None = None) -> str:
    """`count` addresses in a readable unit: "~1.1 x /29", "3 x /24", "/8"."""
    bits = 32 if version == 4 else 128
    if count <= 0:
        return "nothing"
    if prefix is None:
        prefix = bits - (count.bit_length() - 1)
        for narrower in range(prefix, min(bits, prefix + 3) + 1):
            if count % (1 << (bits - narrower)) == 0:
                prefix = narrower
                break
    unit = 1 << (bits - prefix)
    if count % unit == 0:
        times = count // unit
        return f"/{prefix}" if times == 1 else f"{times} x /{prefix}"
    ratio = count / unit
    shown = f"{ratio:.1f}" if ratio < 10 else str(round(ratio))
    if shown.endswith(".0"):
        shown = shown[:-2]
    return f"~{shown} x /{prefix}"


def _share(part: int, whole: int) -> str:
    if not whole:
        return "new"
    share = 100 * part / whole
    return f"{share:.2g}% of the list" if share < 10 else f"{share:.0f}% of the list"


class Change:
    """What an update from `old` to `new` changes: entries that add coverage, and GROSS address space per IP version
    (a swap of one /8 for another is a change of two /8s, not zero)."""

    def __init__(self, old, new) -> None:
        old, new = list(old), list(new)
        self.entries_old = len(old)
        self.before = {v: intervals(old, v) for v in (4, 6)}
        self.after = {v: intervals(new, v) for v in (4, 6)}
        self.added_entries = len(new) - _covered(new, self.before)
        self.removed_entries = len(old) - _covered(old, self.after)
        self.size, self.added, self.removed = {}, {}, {}
        for v in (4, 6):
            common = overlap(self.before[v], self.after[v])
            self.size[v] = size(self.before[v])
            self.added[v] = size(self.after[v]) - common
            self.removed[v] = self.size[v] - common

    def space(self, version: int, which: str) -> str:
        if which == "added":
            count, spans = self.added[version], difference(self.after[version], self.before[version])
        else:
            count, spans = self.removed[version], difference(self.before[version], self.after[version])
        return describe_space(count, version, _widest_prefix(spans, version) if spans else None)

    def summary(self) -> str:
        """ "IPv4: added ~1.1 x /20 (0.01% of the list), removed /24 (0% of the list); entries: 26 added, 4 removed of
        54581"."""
        parts = []
        for v in (4, 6):
            if not (self.added[v] or self.removed[v]):
                continue
            changes = []
            if self.added[v]:
                changes.append(f"added {self.space(v, 'added')} ({_share(self.added[v], self.size[v])})")
            if self.removed[v]:
                changes.append(f"removed {self.space(v, 'removed')} ({_share(self.removed[v], self.size[v])})")
            parts.append(f"IPv{v}: " + ", ".join(changes))
        parts.append(f"entries: {self.added_entries} added, {self.removed_entries} removed of {self.entries_old}")
        return "; ".join(parts)


def _age_row(age: float) -> tuple:
    for row in AGE_CAPS:
        if age <= row[0]:
            return row
    return AGE_CAPS[-1]


def space_cap(version: int, age: float = 0.0) -> int:
    return min(HARD_ADDED_SPACE_CAP[version], _age_row(age)[1][version])


def added_space_allowed(version: int, list_size: int, age: float = 0.0) -> int:
    times = _age_row(age)[2]
    return int(min(space_cap(version, age), max(ADDED_SPACE_FLOOR[version], MAX_CHANGE * list_size) * times))


def _days(age: float) -> str:
    days = max(1, round(age / DAY))
    return "1 day" if days == 1 else f"{days} days"


def hard_problem(old, new) -> str:
    """What even an admin-accepted update may not do without beyond_hard_cap ("" = fine)."""
    change = Change(old, new)
    for v in (4, 6):
        if change.added[v] > HARD_ADDED_SPACE_CAP[v]:
            return (
                f"IPv{v}: added {change.space(v, 'added')}, more than {describe_space(HARD_ADDED_SPACE_CAP[v], v)}"
                " (the hard limit, also when accepted)"
            )
    return ""


def change_problem(old, new, age: float = 0.0) -> str:
    """Why an update from `old` to `new` is too large to apply unattended ("" = fine), readable."""
    old, new = list(old), list(new)
    if not old:
        return ""  # the first download: nothing to compare with (listcheck.sane() limits the width)
    change = Change(old, new)
    allowed = max(MAX_CHANGE * len(old), MIN_ENTRY_CHANGE)
    if change.added_entries > allowed:
        return f"{change.added_entries} new entries, more than half of the {len(old)} in use"
    if change.removed_entries > allowed:
        return f"{change.removed_entries} of the {len(old)} entries in use removed, more than half"
    for v in (4, 6):
        allowed_space = added_space_allowed(v, change.size[v], age)
        cap = space_cap(v, age)
        if change.added[v] > allowed_space or change.added[v] >= cap:
            over = (
                f"the limit is less than {describe_space(cap, v)}"
                if change.added[v] >= cap
                else f"more than the limit of {describe_space(allowed_space, v)}"
            )
            return f"IPv{v}: added {change.space(v, 'added')}, {over} for a list in use {_days(age)} old"
        if change.size[v] and change.removed[v] > MAX_CHANGE * change.size[v]:
            return f"IPv{v}: removed {change.space(v, 'removed')}, more than half of the list"
    return ""


def when(value, now: float) -> float:
    """A unix time from the state: 0 unless a positive finite number not in the future."""
    try:
        t = float(value or 0)
    except (TypeError, ValueError):
        return 0.0
    return t if 0 < t <= now else 0.0


class Held(RuntimeError):
    """An update changes too much to apply unattended: it is held, the list in use is kept."""

    def __init__(self, message: str, digest: str, problem: str, summary: str, age: float, monitor: bool, beyond: bool):
        super().__init__(message)
        self.digest, self.problem, self.summary = digest, problem, summary
        self.age, self.monitor, self.beyond_hard_cap = age, monitor, beyond


class Guard:
    """The budget state of one list: accepted copies <dir>/<time>.txt.gz (the rolling budget), confirmed.json (when
    each replaced copy was last confirmed current), held-space.json.gz (space held updates added, for cooling-off)."""

    def __init__(self, history_dir: str, name: str) -> None:
        self.name = name
        self.dir = os.path.join(history_dir, name)

    # ------------------------------------------------ accepted copies
    def snapshots(self) -> list:
        out = []
        with contextlib.suppress(OSError):
            for fn in os.listdir(self.dir):
                if fn.endswith(".txt.gz") and fn[: -len(".txt.gz")].isdigit():
                    out.append((int(fn[: -len(".txt.gz")]), os.path.join(self.dir, fn)))
        return sorted(out)

    def add_snapshot(self, text: str, applied: int, reset: bool = False) -> None:
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        if reset:
            for _t, p in self.snapshots():
                with contextlib.suppress(OSError):
                    os.remove(p)
            with contextlib.suppress(OSError):
                os.remove(self._confirmed_path())
        p = os.path.join(self.dir, f"{applied}.txt.gz")
        with open(p + ".tmp", "wb") as f:
            f.write(gzip.compress(text.encode(), mtime=0))
        os.replace(p + ".tmp", p)

    def prune(self, keep_from: float) -> None:
        older = [s for s in self.snapshots() if s[0] <= keep_from]
        for _t, p in older[:-1]:
            with contextlib.suppress(OSError):
                os.remove(p)

    def reference(self, at: float):
        """(time applied, intervals) of the copy in use at `at` (the oldest when the history is younger); None when
        there is no readable copy."""
        snaps = self.snapshots()
        if not snaps:
            return None
        older = [s for s in snaps if s[0] <= at]
        applied, p = older[-1] if older else snaps[0]
        try:
            with gzip.open(p, "rt") as f:
                entries = f.read().split()
            return applied, {v: intervals(entries, v) for v in (4, 6)}
        except (OSError, ValueError, EOFError):
            return None

    def _confirmed_path(self) -> str:
        return os.path.join(self.dir, "confirmed.json")

    def confirmed(self) -> dict:
        try:
            with open(self._confirmed_path()) as f:
                raw = json.load(f)
            return {int(k): float(v) for k, v in raw.items()} if isinstance(raw, dict) else {}
        except (OSError, ValueError, TypeError, OverflowError):
            return {}

    def set_confirmed(self, applied: int, confirmed: float) -> None:
        known = {t: c for t, c in self.confirmed().items() if t in {s[0] for s in self.snapshots()}}
        known[applied] = confirmed
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        p = self._confirmed_path()
        with open(p + ".tmp", "w") as f:
            json.dump({str(t): c for t, c in known.items()}, f)
        os.replace(p + ".tmp", p)

    # ------------------------------------------------ cooling-off
    def _held_space_path(self) -> str:
        return os.path.join(self.dir, "held-space.json.gz")

    def held_space(self) -> dict:
        try:
            with gzip.open(self._held_space_path(), "rt") as f:
                raw = json.load(f)
            return {int(v): [(int(a, 16), int(b, 16)) for a, b in spans] for v, spans in raw.items()}
        except (OSError, ValueError, EOFError, TypeError, AttributeError):
            return {}

    def add_held_space(self, old: list, new: list) -> None:
        spans = self.held_space()
        for v in (4, 6):
            spans[v] = union(spans.get(v, []), difference(intervals(new, v), intervals(old, v)))
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        p = self._held_space_path()
        data = {str(v): [[f"{a:x}", f"{b:x}"] for a, b in spans[v]] for v in (4, 6)}
        with open(p + ".tmp", "wb") as f:
            f.write(gzip.compress(json.dumps(data).encode(), mtime=0))
        os.replace(p + ".tmp", p)

    def forget_holds(self) -> None:
        with contextlib.suppress(OSError):
            os.remove(self._held_space_path())

    # ------------------------------------------------ the check
    def problem(self, old: list, new: list, age: float, held_since: float, cooling_since: float, now: float) -> str:
        """Why the update from the list in use `old` to `new` is held ("" = fine): change_problem, the 30-day budget
        and cooling-off (see the module docstring). `age`: of the list in use (frozen while held)."""
        problem = change_problem(old, new, age)
        if problem or not old:
            return problem
        clock = held_since or now  # frozen during a hold: the reference does not move on
        before = {v: intervals(old, v) for v in (4, 6)}
        after = {v: intervals(new, v) for v in (4, 6)}
        if not self.snapshots():  # an install from before 1.8: the list in use is the first copy
            self.add_snapshot("".join(e + "\n" for e in old), int(now))
        ref = self.reference(clock - WINDOW_DAYS * DAY)
        if ref is None:  # a damaged history never widens the limit
            return f"the accepted copies in {self.dir} are not readable (the 30-day budget)"
        applied, spans = ref
        if spans != before:
            confirmed = self.confirmed().get(applied, clock)
            elapsed = clock - confirmed
            window = WINDOW_DAYS * DAY if elapsed <= (WINDOW_DAYS + BUDGET_SLACK_DAYS) * DAY else elapsed
            for v in (4, 6):
                added = size(after[v]) - overlap(spans[v], after[v])
                allowed = added_space_allowed(v, size(spans[v]), window)
                if added > allowed or added >= space_cap(v, window):
                    since = time.strftime("%Y-%m-%d", time.gmtime(applied))
                    return (
                        f"IPv{v}: added {describe_space(added, v)} compared with the list in use {WINDOW_DAYS} days "
                        f"ago (in use since {since}), the limit is less than {describe_space(allowed or 1, v)} "
                        "(the 30-day budget)"
                    )
        if cooling_since and now < cooling_since + COOLING_DAYS * DAY:
            held = self.held_space()
            for v in (4, 6):
                present = overlap(after[v], held.get(v, []))
                allowed = int(COOLING_SHARE * added_space_allowed(v, size(before[v]), 0.0))
                if present and (present > allowed or present >= COOLING_SHARE * space_cap(v, 0.0)):
                    day = time.strftime("%Y-%m-%d", time.gmtime(cooling_since))
                    return (
                        f"IPv{v}: holds {describe_space(present, v)} of the space held on {day}, the limit is less "
                        f"than {describe_space(allowed or 1, v)} (for {COOLING_DAYS} days after a hold, a list may "
                        "take over less than half a day's allowance of the held space)"
                    )
        return ""
