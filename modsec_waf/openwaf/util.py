# SPDX-License-Identifier: Apache-2.0
"""Small helpers shared by the plugin (pure Python)."""

import contextlib
import errno
import fcntl
import ipaddress
import json
import os
import re
import stat
import tempfile
import threading
import time


def ok(msg="Success", **extra):
    r = {"status": True, "msg": msg}
    r.update(extra)
    return r


def err(msg):
    return {"status": False, "msg": msg}


def arg(args, key, default=None):
    """Read a request parameter from the panel's dict_obj (or a plain dict in tests)."""
    try:
        if isinstance(args, dict):
            v = args.get(key)
        elif key in args:
            v = getattr(args, key)
        else:
            v = None
        return v if v is not None else default
    except Exception:
        return default


def to_int(v, default, lo=None, hi=None):
    try:
        v = int(str(v).strip())
    except Exception:
        return default
    if lo is not None and v < lo:
        v = lo
    if hi is not None and v > hi:
        v = hi
    return v


def to_bool(v):
    return str(v).strip().lower() in ("1", "true", "on", "yes")


def norm_ip(raw):
    """Validate an IP / CIDR and return the form @ipMatchFromFile accepts (a /32 or /128 entry stops Apache)."""
    raw = (raw or "").strip()
    if not raw:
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


def esc(s):
    """Escape a value for use inside a double-quoted ModSecurity operator/action argument."""
    return str(s).replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def rx_escape(s):
    return re.sub(r"([.^$*+?(){}\[\]|\\/])", r"\\\1", s)


# ---------------------------------------------------------------- files written by root
# Root (panel, cron) writes logs. Never follow a symlink or write through a hard link there: whoever could create one
# (e.g. the web server user, if it ever owned the directory) could otherwise make root overwrite any file.


def open_nofollow(path, flags, mode=0o640):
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


def open_log(path, truncate=False):
    """File descriptor for appending to (or rewriting) a log file, created 0640 if missing. Refuses symlinks."""
    fd = open_nofollow(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND)
    if truncate:
        os.ftruncate(fd, 0)  # after the checks: O_TRUNC would act before them
    return fd


def redirect_output(path):
    """Send this process's stdout/stderr to `path` (used by the cron/background scripts instead of a shell `>`)."""
    fd = open_log(path, truncate=True)
    for stream in (1, 2):
        os.dup2(fd, stream)
    os.close(fd)


def pop_log_arg(argv):
    """Remove `--log FILE` from argv (in place) and return FILE or None."""
    if "--log" in argv:
        i = argv.index("--log")
        if i + 1 < len(argv):
            path = argv[i + 1]
            del argv[i : i + 2]
            return path
        del argv[i]
    return None


def secure_root_dir(path, mode=0o750):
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


def write_text_atomic(path, text, mode=None):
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


def read_text(path, default=None):
    """File content, or `default` when it does not exist / cannot be read."""
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return default


def read_json(path, default=None):
    """Parsed JSON file, or `default` ({} when not given) when it is missing or not valid JSON."""
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {} if default is None else default


def write_json_atomic(path, data, mode=None, indent=1):
    write_text_atomic(path, json.dumps(data, indent=indent, ensure_ascii=False), mode)
