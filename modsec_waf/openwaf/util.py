# SPDX-License-Identifier: Apache-2.0
"""Small helpers shared by the plugin (pure Python)."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import ipaddress
import json
import logging
import os
import re
import ssl
import stat
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from urllib.parse import unquote_plus


def ok(msg: str = "Success", **extra) -> dict:
    r = {"status": True, "msg": msg}
    r.update(extra)
    return r


def err(msg: str) -> dict:
    return {"status": False, "msg": msg}


def arg(args, key: str, default=None):
    """Read a request parameter from the panel's dict_obj (or a plain dict in tests)."""
    try:
        if isinstance(args, dict):
            v = args.get(key)
        elif key in args:
            v = getattr(args, key)
        else:
            v = None
        return v if v is not None else default
    except (AttributeError, TypeError, KeyError):
        return default


def to_int(v, default: int, lo: int | None = None, hi: int | None = None) -> int:
    try:
        v = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    if lo is not None and v < lo:
        v = lo
    if hi is not None and v > hi:
        v = hi
    return v


def to_bool(v) -> bool:
    return str(v).strip().lower() in ("1", "true", "on", "yes")


IP_TEXT_RE = re.compile(r"[0-9A-Fa-f.:/]{2,50}")


def norm_ip(raw: str | None) -> str | None:
    """Validate an IP / CIDR and return the form @ipMatchFromFile accepts (a /32 or /128 entry stops Apache)."""
    raw = (raw or "").strip()
    if not raw or not IP_TEXT_RE.fullmatch(raw):  # no scope ids, spaces, line breaks: the text goes into list files
        return None
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            if net.prefixlen == net.max_prefixlen:
                return str(net.network_address)
            return str(net)
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def esc(s) -> str:
    """Escape a value for use inside a double-quoted ModSecurity operator/action argument."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def rx_escape(s: str) -> str:
    return re.sub(r"([.^$*+?(){}\[\]|\\/])", r"\\\1", s)


def norm_path(path: str) -> str:
    """A configured path as REQUEST_FILENAME looks after t:urlDecodeUni,t:normalizePath: decoded, no //, /./ or /../."""
    p = unquote_plus(path)
    segs: list = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if segs:
                segs.pop()
            continue
        segs.append(seg)
    out = "/" + "/".join(segs)
    return out + "/" if p.endswith("/") and out != "/" else out


# ---------------------------------------------------------------- files written by root
# Root (panel, cron) writes logs. Never follow a symlink or write through a hard link there: whoever could create one
# (e.g. the web server user, if it ever owned the directory) could otherwise make root overwrite any file.


def open_nofollow(path: str, flags: int, mode: int = 0o640) -> int:
    """os.open() that refuses symlinks (O_NOFOLLOW), FIFOs/devices and files with more than one hard link."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0), mode)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise OSError(errno.EPERM, "not a regular file with a single link", path)
    except BaseException:
        os.close(fd)
        raise
    return fd


def open_log(path: str, truncate: bool = False) -> int:
    """File descriptor for appending to (or rewriting) a log file, created 0640 if missing. Refuses symlinks."""
    fd = open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    if truncate:
        os.ftruncate(fd, 0)  # after the checks: O_TRUNC would act before them
    return fd


def redirect_output(path: str) -> None:
    """Send this process's stdout/stderr to `path` (used by the cron/background scripts instead of a shell `>`)."""
    fd = open_log(path, truncate=True)
    for stream in (1, 2):
        os.dup2(fd, stream)
    os.close(fd)


def pop_log_arg(argv: list) -> str | None:
    """Remove `--log FILE` from argv (in place) and return FILE or None."""
    if "--log" in argv:
        i = argv.index("--log")
        if i + 1 < len(argv):
            path = argv[i + 1]
            del argv[i : i + 2]
            return path
        del argv[i]
    return None


def secure_root_dir(path: str, mode: int = 0o750) -> None:
    """Make a directory that only root writes: owned by root (when running as root), `mode`, no symlinks inside."""
    os.makedirs(path, exist_ok=True)
    if stat.S_ISLNK(os.lstat(path).st_mode):
        raise OSError(errno.ELOOP, "is a symlink", path)
    as_root = os.geteuid() == 0
    if as_root:
        os.chown(path, 0, 0)
    os.chmod(path, mode)
    for top, dirs, files in os.walk(path):
        for name in dirs + files:
            p = os.path.join(top, name)
            if os.path.islink(p):
                os.unlink(p)
            elif as_root:
                os.lchown(p, 0, 0)


def write_text_atomic(path: str, text: str, mode: int | None = None) -> None:
    """Write a file atomically (temp file in the same directory + rename): readers never see half a file."""
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix="." + os.path.basename(path) + ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644 if mode is None else mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------- locking


class LockTimeout(Exception):
    pass


class FileLock:
    """Exclusive lock between processes (flock) that the same thread may take again (re-entrant).

    flock() on a second descriptor of the same file blocks even inside one process, so nested use (e.g. a panel
    method that holds the lock and calls engine.apply(), which takes it too) is counted instead. Waiting never
    blocks inside flock(): it polls with LOCK_NB until the timeout, so a stuck holder cannot hang the panel."""

    _registry: dict = {}
    _registry_guard = threading.Lock()

    def __init__(self, path):
        self.path = path
        self._rlock = threading.RLock()
        self._depth = 0
        self._fd = None

    @classmethod
    def get(cls, path):
        with cls._registry_guard:
            if path not in cls._registry:
                cls._registry[path] = cls(path)
            return cls._registry[path]

    def acquire(self, timeout=60.0):
        deadline = time.monotonic() + max(timeout, 0)
        got = self._rlock.acquire(timeout=timeout) if timeout > 0 else self._rlock.acquire(blocking=False)
        if not got:
            raise LockTimeout(self.path)
        try:
            if self._depth == 0:
                os.makedirs(os.path.dirname(self.path), exist_ok=True)
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except OSError as e:
                        if e.errno not in (errno.EAGAIN, errno.EACCES) or time.monotonic() >= deadline:
                            os.close(fd)
                            raise LockTimeout(self.path) from e
                        time.sleep(0.05)
                self._fd = fd
            self._depth += 1
        except BaseException:
            self._rlock.release()
            raise

    def release(self):
        self._depth -= 1
        if self._depth == 0:
            fd, self._fd = self._fd, None
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)
        self._rlock.release()

    @contextlib.contextmanager
    def hold(self, timeout=60.0):
        self.acquire(timeout)
        try:
            yield self
        finally:
            self.release()


def read_text(path: str, default: str | None = None) -> str | None:
    """File content, or `default` when it does not exist / cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def read_json(path: str, default=None):
    """Parsed JSON file, or `default` ({} when not given) when it is missing or not valid JSON."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


# ---------------------------------------------------------------- logging

LOGGER_NAME = "openwaf"
LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s[%(process)d]: %(message)s"


class _NoFollowFileHandler(logging.StreamHandler):
    """Appends to a log file opened with open_log() (no symlinks, no hard links)."""

    def __init__(self, path):
        super().__init__(os.fdopen(open_log(path), "a", encoding="utf-8"))
        self.openwaf_path = path

    def close(self):
        try:
            self.stream.close()
        finally:
            super().close()


def setup_logging(log_dir: str, level: int = logging.INFO) -> logging.Logger:
    """Send the `openwaf` loggers to <log_dir>/openwaf.log once per process (the panel re-imports the package after
    an upgrade: an existing handler for the same file is kept, not doubled). Never raises: logging is best effort."""
    root = logging.getLogger(LOGGER_NAME)
    root.setLevel(level)
    path = os.path.join(log_dir, "openwaf.log")
    if any(getattr(h, "openwaf_path", None) == path for h in root.handlers):
        return root
    try:
        h = _NoFollowFileHandler(path)
    except OSError as e:
        sys.stderr.write(f"openwaf: cannot log to {path}: {e}\n")
        return root
    h.setFormatter(logging.Formatter(LOG_FORMAT))
    root.addHandler(h)
    return root


def log(msg: str) -> None:
    """Progress line for the cron / background scripts (their stdout is the visible log)."""
    print("[{}] {}".format(time.strftime("%F %T"), msg), flush=True)


# CA bundles of the common distributions (Debian/Ubuntu, RHEL/Alma/Rocky/CentOS, the same via ca-trust, SUSE, others).
# Some aaPanel installs run the panel on a Python linked to aaPanel's own OpenSSL whose default CA file does not exist
# (e.g. /usr/local/openssl111/ssl/cert.pem): every HTTPS download then fails with CERTIFICATE_VERIFY_FAILED.
SYSTEM_CA_BUNDLES = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
)
CA_HINT = (
    "certificate verification failed: this server's Python finds no usable CA certificates (install the "
    "ca-certificates package), or a proxy / firewall intercepts HTTPS (add its root certificate to the system CA bundle)"
)
NAME_HINT = (
    "certificate verification failed: the server's certificate is not valid for this host name (a wrong DNS answer, a "
    "captive portal or a proxy in between?)"
)
OTHER_HINT = "certificate verification failed (the source's certificate is invalid or expired, or a proxy intercepts HTTPS)"
# OpenSSL verify codes that mean "no trusted CA for this chain": unable to get issuer certificate (2), self-signed
# certificate in chain (19), unable to get local issuer certificate (20), unable to verify the first certificate (21)
MISSING_CA_CODES = (2, 19, 20, 21)
HOSTNAME_MISMATCH_CODES = (62, 64)  # hostname / IP address mismatch
_tls_lock = threading.Lock()
_tls: dict = {}


class TLSVerifyError(RuntimeError):
    """A download failed the certificate check (the message says what to do)."""


def _bundle_problem(path: str) -> str | None:
    """Why a CA bundle file must not be trusted, or None. The bundle decides which list downloads are accepted, so it
    must be a regular file (symlinks followed) owned by root (or by the user running this, e.g. tests) that nobody
    else can write."""
    real = os.path.realpath(path)
    try:
        st = os.stat(real)
    except OSError as e:
        return str(e)
    if not stat.S_ISREG(st.st_mode):
        return f"{real} is not a regular file"
    if st.st_uid not in (0, os.geteuid()):
        return f"{real} is not owned by root"
    if st.st_mode & 0o022:
        return f"{real} is writable by group or others"
    return None


def _certifi_bundle() -> str | None:
    try:
        import certifi  # aaPanel's Python ships it (requests depends on it)

        return certifi.where()
    except Exception:  # noqa: BLE001 - a missing or broken certifi only means: no last resort
        return None


def tls_context(bundles=None) -> tuple:
    """(SSLContext, where its CA certificates come from) for downloads - certificate and host name checks stay on.

    Python's defaults are always loaded; the first usable system CA bundle (`bundles`, default SYSTEM_CA_BUNDLES as it
    is when called) is ADDED to them (a default CA path that exists but is empty, as on the aaPanel builds above, loads
    nothing without an error). certifi's bundle is the last resort, used only when no system bundle could be loaded
    (none exists, or every one was skipped or failed to load)."""
    log_ = logging.getLogger(LOGGER_NAME)
    ctx = ssl.create_default_context()
    candidates = [p for p in (SYSTEM_CA_BUNDLES if bundles is None else bundles) if os.path.isfile(p)]
    for path in candidates + [None]:  # None: certifi, after every system bundle
        if path is None:
            path = _certifi_bundle()
            if not path or not os.path.isfile(path) or path in candidates:
                break
        why = _bundle_problem(path)
        if why:
            log_.warning("CA bundle %s skipped: %s", path, why)
            continue
        try:
            ctx.load_verify_locations(cafile=path)
            return ctx, path
        except (OSError, ssl.SSLError) as e:
            log_.warning("CA bundle %s unusable: %s", path, e)
    return ctx, "Python defaults only"


def _shared_tls() -> ssl.SSLContext:
    with _tls_lock:
        if "ctx" not in _tls:
            _tls["ctx"], _tls["source"] = tls_context()
            logging.getLogger(LOGGER_NAME).info("HTTPS downloads: CA certificates from %s", _tls["source"])
        return _tls["ctx"]


def tls_source() -> str:
    """Where the CA certificates of the download context come from (for logs). Never raises."""
    try:
        _shared_tls()
        return _tls["source"]
    except Exception as e:  # noqa: BLE001 - only used for a log line
        return f"unknown ({e})"


def _verify_hint(e: BaseException) -> str | None:
    """The hint for a failed certificate check, or None when `e` is not one."""
    r = getattr(e, "reason", e)
    if isinstance(r, ssl.SSLCertVerificationError):
        code = getattr(r, "verify_code", None)
        if code in MISSING_CA_CODES:
            return CA_HINT
        if code in HOSTNAME_MISMATCH_CODES:
            return NAME_HINT
        return OTHER_HINT
    return CA_HINT if "CERTIFICATE_VERIFY_FAILED" in str(r) else None


def http_get(url: str, timeout: float = 120, method: str = "GET") -> tuple:
    """(body bytes, Last-Modified header) of a URL. HTTPS uses tls_context(); a failed certificate check raises
    TLSVerifyError with what to do about it."""
    req = urllib.request.Request(url, headers={"User-Agent": "openwaf-aapanel"}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_shared_tls()) as r:
            return r.read(), r.headers.get("Last-Modified", "")
    except (urllib.error.URLError, ssl.SSLError) as e:
        hint = _verify_hint(e)
        if hint:
            raise TLSVerifyError(f"{hint} ({e})") from e
        raise


def write_json_atomic(path: str, data, mode: int | None = None, indent: int = 1) -> None:
    write_text_atomic(path, json.dumps(data, indent=indent, ensure_ascii=False), mode)
