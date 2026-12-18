"""Just enough Nostr, in the standard library: NIP-19 npubs, BIP-340 verification, a relay query.

Used to read follow lists (kind 3) for the web of trust. Every event is checked locally (id and
Schnorr signature), so a relay can hide follows but cannot invent them.
"""
import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import time
import urllib.parse

# ---------------------------------------------------------------- NIP-19
_CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3]


def _polymod(values):
    chk = 1
    for v in values:
        b, chk = chk >> 25, (chk & 0x1ffffff) << 5 ^ v
        for i, g in enumerate(_GEN):
            chk ^= g if b >> i & 1 else 0
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def npub_hex(npub):
    """Decode a NIP-19 npub to 64-char hex (bech32 checksum verified). Hex input passes through."""
    s = npub.strip().lower()
    if len(s) == 64 and all(c in "0123456789abcdef" for c in s):
        return s
    hrp, _, data = s.rpartition("1")
    if hrp != "npub" or not data or any(c not in _CS for c in data):
        raise ValueError("bad npub")
    v = [_CS.index(c) for c in data]
    if _polymod(_hrp_expand(hrp) + v) != 1:
        raise ValueError("bad npub")
    bits = "".join(f"{x:05b}" for x in v[:-6])
    out = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits) - 7, 8))
    if len(out) != 32:
        raise ValueError("bad npub")
    return out.hex()


def hex_npub(hexkey):
    data = bytes.fromhex(hexkey)
    bits = "".join(f"{b:08b}" for b in data)
    bits += "0" * (-len(bits) % 5)
    v = [int(bits[i:i + 5], 2) for i in range(0, len(bits), 5)]
    pm = _polymod(_hrp_expand("npub") + v + [0] * 6) ^ 1
    return "npub1" + "".join(_CS[x] for x in v + [(pm >> 5 * (5 - i)) & 31 for i in range(6)])


# ---------------------------------------------------------------- BIP-340
_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8, 1)


def _jdouble(p):
    x, y, z = p
    if z == 0 or y == 0:
        return (0, 1, 0)
    s = 4 * x * y * y % _P
    m = 3 * x * x % _P
    nx = (m * m - 2 * s) % _P
    return nx, (m * (s - nx) - 8 * pow(y, 4, _P)) % _P, 2 * y * z % _P


def _jadd(p, q):
    if p[2] == 0:
        return q
    if q[2] == 0:
        return p
    z1s, z2s = p[2] * p[2] % _P, q[2] * q[2] % _P
    u1, u2 = p[0] * z2s % _P, q[0] * z1s % _P
    s1, s2 = p[1] * z2s * q[2] % _P, q[1] * z1s * p[2] % _P
    if u1 == u2:
        return _jdouble(p) if s1 == s2 else (0, 1, 0)
    h, r = (u2 - u1) % _P, (s2 - s1) % _P
    h2 = h * h % _P
    h3 = h * h2 % _P
    nx = (r * r - h3 - 2 * u1 * h2) % _P
    return nx, (r * (u1 * h2 - nx) - s1 * h3) % _P, h * p[2] * q[2] % _P


def _jmul(p, k):
    r = (0, 1, 0)
    while k:
        if k & 1:
            r = _jadd(r, p)
        p, k = _jdouble(p), k >> 1
    return r


def _tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def schnorr_verify(msg, pubkey, sig):
    """BIP-340 verification. msg is bytes of any length, pubkey 32 bytes, sig 64 bytes."""
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    x = int.from_bytes(pubkey, "big")
    if x >= _P:
        return False
    y2 = (pow(x, 3, _P) + 7) % _P
    y = pow(y2, (_P + 1) // 4, _P)
    if y * y % _P != y2:
        return False
    pt = (x, y if y % 2 == 0 else _P - y, 1)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if r >= _P or s >= _N:
        return False
    e = int.from_bytes(_tagged("BIP0340/challenge", sig[:32] + pubkey + msg), "big") % _N
    rx, ry, rz = _jadd(_jmul(_G, s), _jmul(pt, _N - e))
    if rz == 0:
        return False
    zi = pow(rz, -1, _P)
    ax, ay = rx * zi * zi % _P, ry * zi * zi * zi % _P
    return ay % 2 == 0 and ax == r


def event_id(ev):
    ser = json.dumps([0, ev["pubkey"], ev["created_at"], ev["kind"], ev["tags"], ev["content"]],
                     separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(ser.encode()).hexdigest()


def event_valid(ev):
    try:
        return (event_id(ev) == ev["id"] and
                schnorr_verify(bytes.fromhex(ev["id"]), bytes.fromhex(ev["pubkey"]), bytes.fromhex(ev["sig"])))
    except (KeyError, TypeError, ValueError):
        return False


# ---------------------------------------------------------------- relay query (RFC 6455 client)
class _WS:
    def __init__(self, url, timeout):
        self.deadline = time.monotonic() + timeout
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("ws", "wss"):
            raise ValueError("relay url must be ws:// or wss://")
        port = u.port or (443 if u.scheme == "wss" else 80)
        s = socket.create_connection((u.hostname, port), timeout=timeout)
        try:
            if u.scheme == "wss":
                left = self.deadline - time.monotonic()
                if left <= 0:
                    raise socket.timeout("relay too slow")
                s.settimeout(left)
                s = ssl.create_default_context().wrap_socket(s, server_hostname=u.hostname)
            key = base64.b64encode(os.urandom(16)).decode()
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout("relay too slow")
            s.settimeout(left)
            s.sendall((f"GET {u.path or '/'} HTTP/1.1\r\nHost: {u.hostname}\r\nUpgrade: websocket\r\n"
                       f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
            self.s, self.buf = s, b""
            head = self._until(b"\r\n\r\n")
            want = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            if b" 101 " not in head.split(b"\r\n", 1)[0] or want not in head:
                raise OSError("websocket handshake refused")
        except BaseException:
            s.close()
            raise

    def _fill(self):
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("relay too slow")
        self.s.settimeout(left)
        chunk = self.s.recv(65536)
        if not chunk:
            raise OSError("relay closed")
        self.buf += chunk

    def _read(self, n):
        while len(self.buf) < n:
            self._fill()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _until(self, mark):
        while mark not in self.buf:
            self._fill()
            if len(self.buf) > 65536:
                raise OSError("bad handshake")
        head, self.buf = self.buf.split(mark, 1)
        return head

    def send(self, text, opcode=1):
        data = text.encode() if isinstance(text, str) else text
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x80 | opcode]) + (bytes([0x80 | n]) if n < 126 else
                                          bytes([0xFE]) + struct.pack(">H", n) if n < 65536 else
                                          bytes([0xFF]) + struct.pack(">Q", n))
        self.s.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))

    def recv(self, limit=4 << 20):
        msg = b""
        while True:
            b0, b1 = self._read(2)
            n = b1 & 0x7F
            if n == 126:
                n = struct.unpack(">H", self._read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self._read(8))[0]
            if n + len(msg) > limit:
                raise OSError("frame too large")
            mask = self._read(4) if b1 & 0x80 else None
            data = self._read(n)
            if mask:
                data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            op = b0 & 0x0F
            if op == 8:
                raise OSError("relay closed")
            if op == 9:
                self.send(data[:125], opcode=10)
                continue
            if op == 10:
                continue
            msg += data
            if b0 & 0x80:
                return msg.decode(errors="replace")

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


def query(relays, filt, timeout=15, limit_events=5000, stats=None):
    """Ask each relay for filt; return valid events, newest per (pubkey, kind) for replaceable kinds.

    stats["answered"] counts the relays that finished with EOSE."""
    best = {}
    want_d = filt.get("#d")
    for url in relays:
        ws = None
        try:
            ws = _WS(url, timeout)
            sub = os.urandom(6).hex()
            ws.send(json.dumps(["REQ", sub, filt]))
            n = 0
            while time.monotonic() < ws.deadline and n < limit_events:
                try:
                    msg = json.loads(ws.recv())
                except ValueError:
                    continue
                if not isinstance(msg, list):
                    continue
                if msg[:2] == ["EOSE", sub]:
                    if stats is not None:
                        stats["answered"] = stats.get("answered", 0) + 1
                    break
                if msg[:1] == ["CLOSED"]:
                    break
                if msg[:2] != ["EVENT", sub] or len(msg) < 3 or not isinstance(msg[2], dict):
                    continue
                ev, n = msg[2], n + 1
                if ev.get("kind") not in filt.get("kinds", [ev.get("kind")]):
                    continue
                if "authors" in filt and ev.get("pubkey") not in filt["authors"]:
                    continue
                if type(ev.get("created_at")) is not int or not isinstance(ev.get("tags"), list):
                    continue
                # A relay that ignores #d must not let another list of the same kind shadow this one.
                if want_d and not any(isinstance(t, list) and t[:1] == ["d"] and t[1:2] == want_d[:1]
                                      for t in ev["tags"]):
                    continue
                k = (ev.get("pubkey"), ev.get("kind"))
                if k in best and best[k]["created_at"] >= ev["created_at"]:
                    continue
                if event_valid(ev):
                    best[k] = ev
            ws.send(json.dumps(["CLOSE", sub]))
        except Exception:  # noqa: BLE001 - whatever a relay sends, ask the next one
            pass
        finally:
            if ws:
                ws.close()
    return list(best.values())


def follows(ev):
    """Hex pubkeys from a kind 3 event's p tags."""
    out = []
    for t in ev.get("tags", []):
        if isinstance(t, list) and len(t) >= 2 and t[0] == "p" and isinstance(t[1], str):
            k = t[1].lower()
            if len(k) == 64 and all(c in "0123456789abcdef" for c in k):
                out.append(k)
    return out


def latest(relays, authors, kind, d=None, timeout=20):
    """{author: newest valid event} of a replaceable kind (with d tag d for addressable kinds).

    Raises if no relay answered a batch: "nothing found" must not look like "nobody has a list"."""
    out = {}
    authors = sorted(set(authors))
    for i in range(0, len(authors), 100):
        filt = {"kinds": [kind], "authors": authors[i:i + 100]}
        if d is not None:
            filt["#d"] = [d]
        stats = {}
        evs = query(relays, filt, timeout=timeout, stats=stats)
        if not stats.get("answered"):
            raise RuntimeError(f"no relay answered (kind {kind})")
        for ev in evs:
            if d is not None and ["d", d] not in [t[:2] for t in ev.get("tags", []) if isinstance(t, list)]:
                continue
            out[ev["pubkey"]] = ev
    return out
