"""Small shared helpers: logging, subprocess, state files with locks."""
import contextlib
import datetime as dt
import fcntl
import json
import os
import stat
import pwd
import subprocess

STATE = os.environ.get("BURROWGUARD_STATE", "/var/lib/burrowguard")


def log(msg):
    print(f"{dt.datetime.now():%F %T} {msg}", flush=True)


def current_user():
    return pwd.getpwuid(os.getuid()).pw_name


def as_user(user, cmd):
    """Prefix cmd so it runs as user (root only); a no-op when we already are that user."""
    if not user or user == current_user():
        return cmd
    home = pwd.getpwnam(user).pw_dir
    return ["runuser", "-u", user, "--", "env", f"HOME={home}"] + cmd


def run(cmd, user=None, timeout=60, check=True, input=None):
    p = subprocess.run(as_user(user, cmd), capture_output=True, text=True, timeout=timeout, input=input,
                       stdin=None if input is not None else subprocess.DEVNULL)
    if check and p.returncode:
        from .redact import redact
        raise RuntimeError(f"{' '.join(cmd[:3])} rc={p.returncode} {redact(p.stderr)[:200]}")
    return p.stdout


def load(name, default):
    try:
        with open(os.path.join(STATE, name)) as f:
            return json.load(f)
    except OSError:
        return default
    except ValueError:
        log(f"{name} is not valid JSON: starting from the default")
        return default


def write_json(path, obj):
    """Replace path with obj as JSON, readable by its owner only: whole, or not at all."""
    tmp = f"{path}.tmp{os.getpid()}"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def save(name, obj):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    write_json(os.path.join(STATE, name), obj)


def open_regular(path):
    """A regular file opened for reading, or None. Refuses symlinks, FIFOs and devices and never
    blocks: the path may belong to a user who must not hang or steer root."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        return None
    return os.fdopen(fd, "rb")


def tail_lines(path, n, max_bytes=64 << 20):
    """The last n lines of a regular file (at most max_bytes read)."""
    f = open_regular(path)
    if not f:
        return []
    with f:
        size = os.fstat(f.fileno()).st_size
        f.seek(max(0, size - max_bytes))
        data = f.read(max_bytes)
    lines = data.split(b"\n")
    if size > max_bytes:
        lines = lines[1:]  # partial first line
    if lines and lines[-1] == b"":
        lines.pop()
    return [l.decode(errors="replace") for l in lines[-n:]]


def set_member(name, item, on, cap):
    """Put item on (or take it off) the JSON list `name`, under its lock. Returns whether it is on the
    list afterwards: False after an add means the list is full."""
    with locked(name, []) as items:
        if on and item not in items and len(items) < cap:
            items.append(item)
        elif not on and item in items:
            items.remove(item)
        return item in items


@contextlib.contextmanager
def locked(name, default):
    """Load name under an exclusive lock, yield it, save it on a clean exit.

    The tripwire (timer) and the chat process (long-running) share some state files."""
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    with open(os.open(os.path.join(STATE, name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)) as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        obj = load(name, default)
        yield obj
        save(name, obj)
