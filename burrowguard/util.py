"""Small shared helpers: logging, subprocess, state files with locks."""
import contextlib
import datetime as dt
import fcntl
import json
import os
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
    except (OSError, ValueError):
        return default


def save(name, obj):
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    path = os.path.join(STATE, name)
    tmp = f"{path}.tmp{os.getpid()}"
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        json.dump(obj, f)
    os.replace(tmp, path)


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
