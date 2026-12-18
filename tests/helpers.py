"""Shared test setup: a private state dir and config file, config and Nostr helpers."""
import atexit
import os
import shutil
import sys
import tempfile

STATE = tempfile.mkdtemp(prefix="bg-state-")
_cfg_fd, _CFG = tempfile.mkstemp(prefix="bg-cfg-", suffix=".toml")
os.close(_cfg_fd)
atexit.register(shutil.rmtree, STATE, True)
atexit.register(lambda: os.path.exists(_CFG) and os.remove(_CFG))
os.environ["BURROWGUARD_STATE"] = STATE
os.environ["BURROWGUARD_CONFIG"] = _CFG
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from burrowguard import config, nostr  # noqa: E402

HERE = os.path.dirname(__file__)


def fresh_state():
    for n in os.listdir(STATE):
        p = os.path.join(STATE, n)
        if os.path.isfile(p):
            os.remove(p)


def cfg(**over):
    c = config.load()
    c["node"]["owner_npub"] = "cd" * 32
    for k, v in over.items():
        sec, key = k.split("__")
        c[sec][key] = v
    return c


# BIP-340 signing, test-only (the package only verifies).
def sign(seckey, msg, aux=b"\0" * 32):
    d0 = int.from_bytes(seckey, "big")
    P = nostr._jmul(nostr._G, d0)
    zi = pow(P[2], -1, nostr._P)
    px, py = P[0] * zi * zi % nostr._P, P[1] * zi ** 3 % nostr._P
    d = d0 if py % 2 == 0 else nostr._N - d0
    t = (d ^ int.from_bytes(nostr._tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(nostr._tagged("BIP0340/nonce", t + px.to_bytes(32, "big") + msg), "big") % nostr._N
    R = nostr._jmul(nostr._G, k0)
    zi = pow(R[2], -1, nostr._P)
    rx, ry = R[0] * zi * zi % nostr._P, R[1] * zi ** 3 % nostr._P
    k = k0 if ry % 2 == 0 else nostr._N - k0
    e = int.from_bytes(nostr._tagged("BIP0340/challenge", rx.to_bytes(32, "big") + px.to_bytes(32, "big") + msg),
                       "big") % nostr._N
    return px.to_bytes(32, "big").hex(), (rx.to_bytes(32, "big") + ((k + e * d) % nostr._N).to_bytes(32, "big")).hex()


def event(seckey_int, kind, tags, created_at=1_700_000_000, content=""):
    sk = seckey_int.to_bytes(32, "big")
    pub, _ = sign(sk, b"\0" * 32)
    ev = {"pubkey": pub, "created_at": created_at, "kind": kind, "tags": tags, "content": content}
    ev["id"] = nostr.event_id(ev)
    ev["sig"] = sign(sk, bytes.fromhex(ev["id"]))[1]
    return ev
