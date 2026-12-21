"""Nostr events, relay queries and the web of trust. Run: python3 -m unittest discover -s tests."""
import csv
import json
import os
import time
import unittest
from unittest import mock

from helpers import HERE, fresh_state, cfg, sign, event
from burrowguard import nostr, util, wot


class NostrTest(unittest.TestCase):
    def test_bip340_vectors(self):
        with open(os.path.join(HERE, "data", "bip340_test_vectors.csv")) as f:
            rows = list(csv.DictReader(f))
        self.assertGreater(len(rows), 15)
        for r in rows:
            ok = nostr.schnorr_verify(bytes.fromhex(r["message"]), bytes.fromhex(r["public key"]),
                                      bytes.fromhex(r["signature"]))
            self.assertEqual(ok, r["verification result"] == "TRUE", r["index"])
            if r["secret key"]:
                pub, sig = sign(bytes.fromhex(r["secret key"]), bytes.fromhex(r["message"]),
                                bytes.fromhex(r["aux_rand"]))
                self.assertEqual((pub.upper(), sig.upper()), (r["public key"], r["signature"]), r["index"])

    def test_npub(self):
        h = "7e7e9c42a91bfef19fa929e5fda1b72e0ebc1a4c1141673e2794234d86addf4e"
        npub = "npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg"
        self.assertEqual(nostr.npub_hex(npub), h)
        self.assertEqual(nostr.hex_npub(h), npub)
        self.assertEqual(nostr.npub_hex(h.upper()), h)
        for bad in (npub[:-1] + "h", "nsec1" + npub[5:], "npub1"):
            with self.assertRaises(ValueError):
                nostr.npub_hex(bad)

    def test_event_valid(self):
        ev = event(7, 3, [["p", "ab" * 32]])
        self.assertTrue(nostr.event_valid(ev))
        self.assertEqual(nostr.follows(ev), ["ab" * 32])
        for k, v in (("content", "x"), ("created_at", 1), ("tags", [["p", "cd" * 32]])):
            self.assertFalse(nostr.event_valid(dict(ev, **{k: v})), k)
        forged = dict(ev, tags=[["p", "cd" * 32]])
        forged["id"] = nostr.event_id(forged)  # right id, old signature
        self.assertFalse(nostr.event_valid(forged))

    def test_query_survives_a_hostile_relay(self):
        good = event(7, 30000, [["d", "burrowguard"], ["p", "ab" * 32]])
        bad_tags = event(8, 30000, {})  # valid signature, non-list tags
        scripts = {
            "wss://bad": lambda sub: [
                json.dumps(["EVENT", sub, {"pubkey": good["pubkey"], "kind": 30000, "created_at": 1, "tags": None}]),
                "[" * 100000,
            ],
            "wss://good": lambda sub: [
                json.dumps(["EVENT", sub, bad_tags]),
                json.dumps(["EVENT", sub, good]),
                json.dumps(["EOSE", sub]),
            ],
        }

        class FakeWS:
            def __init__(self, url, timeout):
                self.url = url
                self.deadline = time.monotonic() + timeout
                self.msgs = []

            def send(self, text):
                msg = json.loads(text)
                if msg[0] == "REQ":
                    self.msgs = list(scripts[self.url](msg[1]))

            def recv(self):
                return self.msgs.pop(0) if self.msgs else ""

            def close(self):
                pass

        stats = {}
        with mock.patch.object(nostr, "_WS", FakeWS):
            got = nostr.query(["wss://bad", "wss://good"], {"kinds": [30000], "#d": ["burrowguard"]}, stats=stats)
        self.assertEqual(got, [good])
        self.assertEqual(stats["answered"], 1)

    def test_ws_handshake_deadline(self):
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        stop = threading.Event()

        def slow():
            try:
                srv.settimeout(2.0)
                conn, _ = srv.accept()
                with conn:
                    while not stop.is_set():
                        try:
                            conn.sendall(b"x")
                        except OSError:
                            break
                        stop.wait(0.2)
            except OSError:
                pass

        t = threading.Thread(target=slow, daemon=True)
        t.start()
        try:
            t0 = time.monotonic()
            with self.assertRaises(OSError):
                nostr._WS(f"ws://127.0.0.1:{port}", timeout=0.5)
            self.assertLess(time.monotonic() - t0, 1.5)
        finally:
            stop.set()
            srv.close()
            t.join(timeout=2)


class WotTest(unittest.TestCase):
    def setUp(self):
        fresh_state()

    def graph(self, lists, follows_owner):
        owner_ev = event(1, 3, [["p", k] for k in follows_owner], created_at=100)
        owner = owner_ev["pubkey"]

        def latest(relays, authors, kind, d=None):
            if kind == 3:
                return {owner: owner_ev} if owner in authors else {}
            return {e["pubkey"]: e for e in lists if e["pubkey"] in authors}
        return owner, latest

    def test_vouch_lists(self):
        a = event(2, 30000, [["d", "burrowguard"], ["p", "a1" * 32], ["p", "a2" * 32]])
        b = event(3, 30000, [["d", "burrowguard"], ["p", "b1" * 32], ["p", "a1" * 32]])
        stranger = event(4, 30000, [["d", "burrowguard"], ["p", "c1" * 32]])
        owner, latest = self.graph([a, b, stranger], [a["pubkey"], b["pubkey"]])
        c = cfg(node__owner_npub=owner)
        w = wot.refresh(c, latest=latest)
        self.assertEqual(w["people"][0], owner)
        self.assertEqual(wot.owners(w, "a1" * 32), {a["pubkey"], b["pubkey"]})
        self.assertEqual(wot.owners(w, "B1" * 32), {b["pubkey"]})
        self.assertEqual(wot.owners(w, "c1" * 32), set())  # not followed by the owner
        util.save("peers.json", [stranger["pubkey"]])      # added on the dashboard: a person without a follow
        w = wot.refresh(c, latest=latest)
        self.assertEqual(wot.owners(w, "c1" * 32), {stranger["pubkey"]})
        os.remove(os.path.join(util.STATE, "peers.json"))

    def test_stale_list_never_wins(self):
        new = event(2, 30000, [["d", "burrowguard"]], created_at=200)  # revoked everything
        old = event(2, 30000, [["d", "burrowguard"], ["p", "a1" * 32]], created_at=100)
        owner, latest = self.graph([new], [new["pubkey"]])
        c = cfg(node__owner_npub=owner)
        wot.refresh(c, latest=latest)
        _, latest_old = self.graph([old], [new["pubkey"]])
        w = wot.refresh(c, latest=latest_old)
        self.assertEqual(wot.owners(w, "a1" * 32), set())

    def test_follows_cap_logged(self):
        many = [f"{i:064x}" for i in range(1, 1002)]
        owner, latest = self.graph([], many)
        c = cfg(node__owner_npub=owner)
        with mock.patch.object(wot, "log") as log_m:
            w = wot.refresh(c, latest=latest)
        self.assertEqual(len(w["people"]), 1 + wot.MAX_PEOPLE)
        msgs = [call.args[0] for call in log_m.call_args_list]
        self.assertEqual(sum("1001" in m and "1000" in m for m in msgs), 1, msgs)
