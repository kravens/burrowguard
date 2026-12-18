"""Messages to the owner chat, with an outbox and syslog fallback when White Noise is unreachable."""
import datetime as dt
import hashlib
import os
import subprocess

from .redact import clean_for_phone
from .transport import Transport
from .util import STATE, log


def owner(cfg, text, key=None, tr=None):
    """Send text to the owner chat. Returns True on send."""
    text = clean_for_phone(text, 3500)
    key = key or hashlib.sha256(text.encode()).hexdigest()[:32]
    tr = tr or Transport(cfg)
    ok = False
    try:
        group = tr.ids()["owner_group"]
        ok = bool(group) and tr.send(group, text, key)
    except Exception as e:  # noqa: BLE001 - alerting must never crash the tripwire
        log(f"notify error: {e}")
    if not ok and os.getuid() == 0:
        os.makedirs(STATE, mode=0o700, exist_ok=True)
        with open(os.path.join(STATE, "outbox.log"), "a") as f:
            f.write(f"--- {dt.datetime.now():%F %T}\n{text}\n")
        subprocess.run(["logger", "-p", "auth.crit", "-t", "burrowguard", "--", text[:800]])
    return ok
