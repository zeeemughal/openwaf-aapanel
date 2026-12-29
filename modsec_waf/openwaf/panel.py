# SPDX-License-Identifier: Apache-2.0
"""The only place that talks to aaPanel's `public` module. Falls back to plain Python outside the panel."""

from __future__ import annotations

import os
import subprocess
import sys
from typing import Sequence

try:  # inside the panel process, or a cron script on a panel host
    if os.environ.get("OPENWAF_NO_PANEL"):
        raise ImportError("panel disabled")
    if os.path.isdir("/www/server/panel/class"):
        os.chdir("/www/server/panel")  # aaPanel's helpers use paths relative to the panel directory
        if "/www/server/panel/class" not in sys.path:
            sys.path.insert(0, "/www/server/panel/class")
    import public  # noqa: F401
except Exception:  # tests / CI
    public = None

from . import paths
from .util import open_log


def shell(cmd: str) -> str:
    if public:
        out = public.ExecShell(cmd)
        return (out[0] or "") + (out[1] or "")
    p = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    return p.stdout.decode("utf-8", "replace")


def script_running(name: str) -> bool:
    """Is lib/<name> (e.g. "geo.py", "build_modsec.sh") running? The [x] keeps pgrep from matching its own shell."""
    out = shell(f"pgrep -f '[m]odsec_waf/lib/{name}' 2>/dev/null || true")
    return any(line.strip().isdigit() for line in out.splitlines())  # pids only: an error message is not a match


def start_script(name: str, args: Sequence[str] = (), log: str | None = None, truncate: bool = True) -> None:
    """Start lib/<name> detached (own session, survives the panel), output to `log` (no shell, no symlink following;
    emptied first unless `truncate` is False)."""
    exe = ["bash"] if name.endswith(".sh") else [paths.PANEL_PY]
    out = open_log(log, truncate=truncate) if log else subprocess.DEVNULL
    try:
        subprocess.Popen(
            exe + [os.path.join(paths.PLUGIN_DIR, "lib", name), *args],
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            close_fds=True,
            cwd="/",
        )
    finally:
        if log:
            os.close(out)


def write_log(msg: str) -> None:
    if public:
        public.WriteLog("OpenWAF", msg)


def random_id(n: int = 8) -> str:
    if public:
        return public.GetRandomString(n)
    import random
    import string

    return "".join(random.choice(string.ascii_letters + string.digits) for _ in range(n))


def tail(path: str, lines: int) -> str:
    if public:
        return public.GetNumLines(path, lines)
    with open(path, errors="replace") as f:
        return "".join(f.readlines()[-lines:])


def webserver() -> str:
    try:
        return public.GetWebServer() if public else "apache"
    except Exception:
        return "apache"


def reload_apache() -> None:
    """Graceful reload through the panel when available (it knows its own service scripts)."""
    if public:
        public.serviceReload()
    elif os.path.exists("/etc/init.d/httpd"):
        shell("/etc/init.d/httpd reload")
    else:
        shell(paths.APACHE + "/bin/apachectl -k graceful")


def sites() -> dict:
    """{site name: {"id", "domains": [...]}} from the panel database."""
    if not public:
        return {}
    rows = public.M("sites").field("id,name").order("id asc").select()
    out: dict = {}
    if not isinstance(rows, list):
        return out
    for s in rows:
        doms = public.M("domain").where("pid=?", (s["id"],)).field("name").select()
        names = [d["name"].lower() for d in doms if isinstance(d, dict)] if isinstance(doms, list) else []
        if s["name"].lower() not in names:
            names.insert(0, s["name"].lower())
        out[s["name"]] = {"id": s["id"], "name": s["name"], "domains": names}
    return out
