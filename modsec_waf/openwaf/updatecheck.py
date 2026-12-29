# SPDX-License-Identifier: Apache-2.0
"""Update notice: the daily list job starts lib/update_check.py (its own process), which asks GitHub at most once a day
whether a newer OpenWAF for aaPanel release exists. It only TELLS the admin (Overview banner, Settings) - it never
downloads or installs anything, and never re-applies rules or reloads Apache. "Check now" (check_now) asks at once,
at most once a minute. Installing is a separate step an admin starts (openwaf.selfupdate).

What is sent: one HTTPS GET to api.github.com (TLS verified with the plugin's CA context, no redirects followed, one
10 s deadline for the whole request including the name lookup) with a generic User-Agent - no install id, host name,
version, config, cookie or ETag. GitHub sees the server's IP address. `update_check: false` = no request at all.

What is kept from the answer: only the version, after a strict check (`vX.Y.Z`), and the publication date when it is
a plain timestamp. The release-notes link is built here from that version - the answer's URLs and text are never used.
Whether an update is available is decided when the status is read (an upgrade clears the notice at once). State:
<data>/state/update_check.json (the last check) and update_dismissed.json (the version the admin dismissed); damaged
state files never break the status.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, NamedTuple

from . import paths

REPO = "zeeemughal/openwaf-aapanel"
API_URL = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES = f"https://github.com/{REPO}/releases/tag/v"
USER_AGENT = "openwaf-update-check"
TIMEOUT = 10.0  # seconds for the whole request: name lookup, connect, TLS, headers and body (a worker thread)
MAX_BYTES = 64 * 1024  # a real answer is ~20 KB; anything larger is refused
CHUNK = 8192
MIN_INTERVAL = 20 * 3600  # the daily job asks at most this often (a manual run of lib/lists.py does not ask again)
JITTER = 900.0  # random delay before the request, so installations do not all ask at the same minute
COOLDOWN = 60  # "Check now" asks at most this often (GitHub's unauthenticated rate limit is shared per IP address)
MAX_REDIRECTS = 3  # downloads only (openwaf.selfupdate): GitHub sends release assets to its asset host
MAX_TIME = 2.0**53  # larger "timestamps" in a state file are damage, not time

_NUM = r"(0|[1-9][0-9]{0,5})"
VERSION_RE = re.compile(rf"\A{_NUM}\.{_NUM}\.{_NUM}\Z", re.ASCII)
TAG_RE = re.compile(rf"\Av{_NUM}\.{_NUM}\.{_NUM}\Z", re.ASCII)
PUBLISHED_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z", re.ASCII)


class CheckError(Exception):
    """A check that did not give an answer: the message is ours (never text from the server)."""


class Response(NamedTuple):
    status: int
    body: bytes = b""


Fetcher = Callable[[str, dict], Response]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # a 3xx becomes an HTTPError (= could not check)
        return None


def redirect_allowed(url: str, hosts: tuple) -> bool:
    """A redirect target we follow: https, one of `hosts`, the default port, no user info."""
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        return False
    return u.scheme == "https" and (u.hostname or "") in hosts and port in (None, 443) and not u.username and not u.password


class _HostRedirect(urllib.request.HTTPRedirectHandler):
    """Follows at most MAX_REDIRECTS redirects, each to an allowed host only (anything else = could not download)."""

    max_redirections = MAX_REDIRECTS

    def __init__(self, hosts: tuple) -> None:
        super().__init__()
        self.hosts = hosts

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if not redirect_allowed(newurl, self.hosts):
            fp.close()
            raise CheckError("redirected to an unexpected address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(url: str, headers: dict, cap: int, hosts: tuple = ()) -> Response:
    from .util import tls_context

    tls = urllib.request.HTTPSHandler(context=tls_context()[0])  # verifies the certificate and host name
    opener = urllib.request.build_opener(_HostRedirect(hosts) if hosts else _NoRedirect(), tls)
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            length = response.headers.get("Content-Length")
            if length and length.strip().isdigit() and int(length) > cap:
                raise CheckError("answer too large")
            body = bytearray()
            while True:
                chunk = response.read(CHUNK)
                if not chunk:
                    return Response(response.status, bytes(body))
                body += chunk
                if len(body) > cap:
                    raise CheckError("answer too large")
    except urllib.error.HTTPError as error:
        with error:
            return Response(error.code)


def https_get(url: str, headers: dict, timeout: float = TIMEOUT, cap: int = MAX_BYTES, hosts: tuple = ()) -> Response:
    """GET `url` over verified TLS, body capped at `cap` bytes, the WHOLE request (name lookup included) within
    `timeout` seconds: it runs in a worker thread that is abandoned at the deadline. No redirects, unless `hosts` names
    the hosts a redirect may go to. HTTP errors (403, 429, ...) come back as a Response; anything else raises. Tests
    pass their own fetcher (and block this one)."""
    result: dict = {}

    def work() -> None:
        try:
            result["ok"] = _get(url, headers, cap, hosts)
        except BaseException as error:  # noqa: BLE001 - handed to the caller
            result["error"] = error

    worker = threading.Thread(target=work, name="openwaf-update-check", daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise CheckError("timed out")
    if "error" in result:
        raise result["error"]
    return result["ok"]


def parse_version(text: Any) -> tuple | None:
    """`X.Y.Z` -> (X, Y, Z); anything else (`1.2`, `1.2.3-rc1`, `01.2.3`) -> None."""
    match = VERSION_RE.match(text) if isinstance(text, str) else None
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _published(value: Any) -> str:
    return value if isinstance(value, str) and PUBLISHED_RE.match(value) else ""


def parse_answer(body: bytes) -> dict:
    """The release JSON -> {"latest": "X.Y.Z", "published_at": "..." or ""}; CheckError when it is not a plain,
    published release with a `vX.Y.Z` tag."""
    try:
        data = json.loads(body.decode("utf-8"), parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise CheckError("invalid answer (not JSON)") from None
    if not isinstance(data, dict):
        raise CheckError("invalid answer (not a release)")
    if data.get("draft") or data.get("prerelease"):
        raise CheckError("invalid answer (draft or pre-release)")
    tag = data.get("tag_name")
    match = TAG_RE.match(tag) if isinstance(tag, str) else None
    if not match:
        raise CheckError("invalid answer (the tag is not vX.Y.Z)")
    return {
        "latest": f"{int(match[1])}.{int(match[2])}.{int(match[3])}",
        "published_at": _published(data.get("published_at")),
    }


def release_url(version: str) -> str:
    """The release notes of `version` (validated): built here, never taken from GitHub's answer."""
    if not parse_version(version):
        raise ValueError(f"not a version: {version!r}")
    return RELEASES + version


def request_headers() -> dict:
    """Always the same: nothing that could tell installations apart."""
    return {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}


def _number(value: Any) -> float:
    """A timestamp from a state file: finite, 0 <= t < 2**53, else 0 (Infinity / NaN / 1e400 / a list = damage)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    number = float(value)
    return number if math.isfinite(number) and 0 <= number < MAX_TIME else 0.0


def check(state: dict, fetcher: Fetcher, now: float) -> dict:
    """One request; returns the new state. Never raises. A failed check keeps the last version found."""
    known = str(state["latest"]) if parse_version(state.get("latest")) else ""
    new: dict = {
        "checked_at": int(now),
        "ok": False,
        "error": "",
        "latest": known,
        "published_at": _published(state.get("published_at")) if known else "",
        "last_ok_at": int(_number(state.get("last_ok_at"))),
    }
    try:
        response = fetcher(API_URL, request_headers())
        if response.status == 200:
            new.update(parse_answer(response.body))
        elif response.status in (403, 429):
            raise CheckError(f"GitHub refused the request (HTTP {response.status}, probably its rate limit)")
        elif response.status == 404:
            raise CheckError("no release found (HTTP 404)")
        else:
            raise CheckError(f"unexpected answer (HTTP {int(response.status)})")
    except CheckError as error:
        new["error"] = str(error)
    except (OSError, ValueError) as error:  # URLError, TLS errors, http.client errors
        reason = getattr(error, "reason", None) or error  # only the class: a proxy's reason text is not ours
        new["error"] = f"network error ({type(reason).__name__})"
    except Exception as error:  # noqa: BLE001 - the daily job must go on, whatever happened
        new["error"] = f"check failed: {type(error).__name__}"
    else:
        new["ok"] = True
        new["last_ok_at"] = int(now)
    return new


def state_path() -> str:
    return os.path.join(paths.STATE_DIR, "update_check.json")


def dismissed_path() -> str:
    return os.path.join(paths.STATE_DIR, "update_dismissed.json")


def _no_constant(name: str) -> None:
    raise ValueError(f"{name} is not JSON")


def _read(path: str) -> dict:
    """A state file; {} when missing or damaged (Infinity / NaN, not an object, ...)."""
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f, parse_constant=_no_constant)
    except (OSError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _write(path: str, data: dict) -> None:
    from .util import write_json_atomic

    write_json_atomic(path, data, mode=0o644)


def run(
    enabled: bool,
    fetcher: Fetcher | None = None,
    now: float | None = None,
    sleep: Callable[[float], None] = time.sleep,
    jitter: Callable[[float, float], float] = random.uniform,
) -> dict | None:
    """The daily job's check: nothing when disabled (no request) or when the last check is less than MIN_INTERVAL
    old; else a random delay, one request, the state saved. Returns the new state (None = no request). Never raises,
    never touches rules or Apache."""
    if not enabled:
        return None
    given = now
    now = time.time() if given is None else given
    state = _read(state_path())
    last = _number(state.get("checked_at"))
    if last > now:  # the clock was ahead when it was saved: count it as now (the next check comes in a day, not a year)
        with contextlib.suppress(OSError):
            _write(state_path(), dict(state, checked_at=int(now)))
        return None
    if last and now - last < MIN_INTERVAL:
        return None
    sleep(jitter(0.0, JITTER))
    new = check(state, fetcher or https_get, time.time() if given is None else given)
    with contextlib.suppress(OSError):
        _write(state_path(), new)
    return new


def lock_path() -> str:
    return os.path.join(paths.STATE_DIR, "update_check.lock")


def check_now(enabled: bool, fetcher: Fetcher | None = None, now: float | None = None) -> dict:
    """The "Check now" button: one request at once (no daily interval, no random delay), but at most one per COOLDOWN
    seconds and one at a time. Returns {"checked": bool, "msg": "..."}; the result is read with status(). Nothing when
    disabled (no request)."""
    from .util import FileLock, LockTimeout

    if not enabled:
        return {"checked": False, "msg": "The update notice is off (Settings) - no request was made"}
    try:
        with FileLock.get(lock_path()).hold(0):
            now = time.time() if now is None else now
            state = _read(state_path())
            last = _number(state.get("checked_at"))
            if last <= now and now - last < COOLDOWN:  # a check time in the future (clock was ahead) never blocks it
                return {"checked": False, "msg": "Checked less than a minute ago - try again in a minute"}
            new = check(state, fetcher or https_get, now)
            with contextlib.suppress(OSError):
                _write(state_path(), new)
    except LockTimeout:
        return {"checked": False, "msg": "A check is already running"}
    if not new["ok"]:
        return {"checked": True, "msg": "Could not check: " + new["error"]}
    return {"checked": True, "msg": "Latest release: " + (new["latest"] or "-")}


def dismissed() -> str:
    v = _read(dismissed_path()).get("version")
    return str(v) if parse_version(v) else ""


def dismiss(version: str) -> None:
    """Hide the notice for `version` (a newer release shows it again)."""
    if not parse_version(version):
        raise ValueError("not a version")
    _write(dismissed_path(), {"version": version})


def status(enabled: bool, current: str) -> dict:
    """For the Overview / Settings: the last check and whether a newer release than `current` exists (not dismissed).
    Never raises: a damaged state counts as "never checked"."""
    out: dict = {"enabled": bool(enabled), "current": current}
    if not enabled:
        return out
    try:
        state = _read(state_path())
        latest = str(state["latest"]) if parse_version(state.get("latest")) else ""
        running, newest = parse_version(current), parse_version(latest)
        available = bool(running and newest and newest > running)
        out.update(
            {
                "latest": latest,
                "update_available": available,
                "dismissed": available and dismissed() == latest,
                "release_url": release_url(latest) if available else "",
                "published_at": _published(state.get("published_at")) if latest else "",
                "checked_at": int(_number(state.get("checked_at"))),
                "ok": state.get("ok") is True,
                "error": str(state.get("error") or "")[:200],
            }
        )
    except Exception:  # noqa: BLE001 - the Overview must never depend on this optional feature
        out["error"] = "update state unreadable"
    return out
