"""The dashboard: who gets in, and what the page may do. Run: python3 -m unittest discover -s tests."""
import io
import json
import time
import unittest
from unittest import mock

from helpers import fresh_state, cfg, event
from burrowguard import dashboard, util

HOST = "100.100.1.5:8377"
OWNER_SK = 7


class DashboardTest(unittest.TestCase):
    def setUp(self):
        fresh_state()
        for d in (dashboard.SESSIONS, dashboard.CHALLENGES, dashboard.FAILS):
            d.clear()
        self.c = cfg(node__owner_npub=event(OWNER_SK, 1, [])["pubkey"])
        p = mock.patch.object(dashboard.notify, "owner")
        self.notify = p.start()
        self.addCleanup(p.stop)

    def req(self, method, path, body=None, cookie="", host=HOST, remote="100.100.1.9", origin=None):
        raw = json.dumps(body).encode() if body is not None else b""
        env = {"REQUEST_METHOD": method, "PATH_INFO": path, "HTTP_HOST": host, "REMOTE_ADDR": remote,
               "HTTP_COOKIE": cookie, "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw),
               "HTTP_ORIGIN": origin or f"http://{host}"}
        return dashboard.handle(self.c, env)

    def signed(self, sk=OWNER_SK, host=HOST, challenge=None, path="/api/login", **k):
        challenge = challenge or self.req("GET", "/api/challenge")[1]["challenge"]
        tags = [["u", f"http://{host}{path}"], ["method", "POST"], ["challenge", challenge]]
        return event(sk, k.pop("kind", dashboard.KIND), tags, created_at=k.pop("created_at", int(time.time())))

    def login(self, ev=None):
        code, _, headers = self.req("POST", "/api/login", {"event": ev or self.signed()})
        self.assertEqual(code, 200)
        return dict(headers)["Set-Cookie"].split(";")[0]

    def test_network_and_host(self):
        self.assertEqual(self.req("GET", "/")[0], 200)
        self.assertEqual(self.req("GET", "/", host="127.0.0.1:8377", remote="127.0.0.1")[0], 200)
        self.assertEqual(self.req("GET", "/", remote="::ffff:192.168.1.4")[0], 200)
        self.assertEqual(self.req("GET", "/", remote="45.155.205.7")[0], 403)            # not a trusted net
        self.assertEqual(self.req("GET", "/", host="evil.example:8377")[0], 403)         # rebinding page
        self.assertEqual(self.req("GET", "/", host="45.155.205.7:8377")[0], 403)
        self.c["dashboard"]["hosts"] = ["mynode.example.ts.net"]
        self.assertEqual(self.req("GET", "/", host="mynode.example.ts.net")[0], 200)

    def test_login(self):
        self.assertEqual(self.req("GET", "/api/state")[0], 401)
        self.assertEqual(self.req("POST", "/api/act", {"verb": "contain"})[0], 401)
        bad = lambda ev, **k: self.assertEqual(self.req("POST", "/api/login", {"event": ev}, **k)[0], 401)
        bad(self.signed(sk=8))                                     # not the owner's key
        bad(self.signed(kind=1))
        bad(self.signed(host="100.100.1.6:8377"))                  # signed for another page
        bad(self.signed(created_at=int(time.time()) - 900))
        bad(self.signed(challenge="ab" * 16))                      # a challenge this node never gave
        forged = self.signed()
        forged["sig"] = "00" * 64
        bad(forged)
        bad("junk")
        self.notify.assert_not_called()
        ev = self.signed()
        cookie = self.login(ev)
        self.notify.assert_called_once()                           # every login reaches the owner chat
        bad(ev)                                                    # a challenge opens one session only
        self.assertEqual(self.req("POST", "/api/login", {"event": self.signed()},
                                  origin="http://evil.example")[0], 403)
        with mock.patch.object(dashboard, "state", return_value={"ok": 1}):
            self.assertEqual(self.req("GET", "/api/state", cookie=cookie)[0], 200)
            self.assertEqual(self.req("GET", "/api/state", cookie="bg=guess")[0], 401)
            self.assertEqual(self.req("POST", "/api/logout", {}, cookie=cookie)[0], 200)
            self.assertEqual(self.req("GET", "/api/state", cookie=cookie)[0], 401)
            cookie = self.login()
            with mock.patch.object(dashboard.time, "time", return_value=time.time() + dashboard.SESSION_TTL + 1):
                self.assertEqual(self.req("GET", "/api/state", cookie=cookie)[0], 401)

    def test_failed_logins_are_capped(self):
        for _ in range(dashboard.MAX_FAILS):
            self.assertEqual(self.req("POST", "/api/login", {"event": {}})[0], 401)
        self.assertEqual(self.req("POST", "/api/login", {"event": self.signed()})[0], 429)

    def test_actions(self):
        cookie = self.login()
        act = lambda verb, *args: self.req("POST", "/api/act", {"verb": verb, "args": list(args)}, cookie=cookie)[1]
        self.assertEqual(self.req("POST", "/api/act", {"verb": "block", "args": [1]}, cookie=cookie)[0], 400)
        self.assertEqual(self.req("POST", "/api/act", {"verb": "block", "args": ["45.155.205.7"]}, cookie=cookie,
                                  origin="http://evil.example")[0], 403)
        tr = mock.Mock()
        tr.ids.return_value = {"account": "99" * 32, "owner_group": "0a" * 16, "colony_groups": []}
        with mock.patch.object(dashboard, "Transport", return_value=tr), \
                mock.patch.object(dashboard.firewall, "unblock") as unblock, \
                mock.patch.object(dashboard.wot, "refresh", side_effect=RuntimeError("no relay")):
            with mock.patch.object(dashboard.chat.firewall, "block", return_value=(True, "")) as block:
                self.assertIn("Blocked", act("block", "45.155.205.7", "2")["message"])
                self.assertEqual(block.call_args.args[1:3], ("45.155.205.7", 7200.0))
            self.assertIn("never blocked again", act("allow", "45.155.205.7")["message"])
            unblock.assert_called_once_with("45.155.205.7")
            self.assertEqual(util.load("allow.json", []), ["45.155.205.7"])
            self.assertIn("not a public", act("allow", "10.0.0.1")["message"])
            act("disallow", "45.155.205.7")
            self.assertEqual(util.load("allow.json", []), [])
            self.assertIn("Peer added", act("peer", "ab" * 32)["message"])
            self.assertEqual(util.load("peers.json", []), ["ab" * 32])
            self.assertIn("Not an npub", act("peer", "npub1nope")["message"])
            act("unpeer", "ab" * 32)
            self.assertEqual(util.load("peers.json", []), [])
            self.assertIn("owner chat", act("join", "0a" * 16)["message"])
            self.assertIn("whole group id", act("join", "0c")["message"])
            act("join", "0C" * 16)
            self.assertEqual(util.load("colonies.json", []), ["0c" * 16])
            act("leave", "0c" * 16)
            self.assertEqual(util.load("colonies.json", []), [])
            self.assertIn("Unknown", act("sh", "id")["message"])

    def test_rearm_needs_a_fresh_signature(self):
        cookie = self.login()
        post = lambda body, c=cookie: self.req("POST", "/api/rearm", body, cookie=c)
        with mock.patch.object(dashboard.tripwire, "rearm", return_value=["lnbits"]) as rearm:
            self.assertEqual(post({"event": self.signed(path="/api/rearm")}, c="")[0], 401)   # no session
            self.assertEqual(post({})[0], 401)                                                # the cookie alone
            self.assertEqual(post({"event": self.signed()})[0], 401)                          # a login signature
            self.assertEqual(post({"event": self.signed(sk=8, path="/api/rearm")})[0], 401)
            self.assertIn("Unknown", self.req("POST", "/api/act", {"verb": "rearm"}, cookie=cookie)[1]["message"])
            rearm.assert_not_called()
            self.assertEqual(self.req("GET", "/api/state", cookie="bg=x")[0], 401)
            ev = self.signed(path="/api/rearm")
            code, body, _ = post({"event": ev})
            self.assertEqual((code, body["message"][-16:]), (200, "Started: lnbits."))
            self.assertEqual(post({"event": ev})[0], 401)                                     # once only
            rearm.assert_called_once()
            self.assertEqual(self.req("POST", "/api/login", {"event": self.signed(path="/api/rearm")})[0], 401)

    def test_bind_must_be_a_trusted_address(self):
        ok = ["127.0.0.1:8377", "100.100.1.5:8377", "[fd7a:115c:a1e0::1]:8377"]
        self.c["dashboard"]["bind"] = ok
        self.assertEqual(dashboard.binds(self.c), ok)
        for bad in ("0.0.0.0:8377", "[::]:8377", "45.155.205.7:8377", "mynode:8377", "unix:/run/x.sock", ":8377"):
            self.c["dashboard"]["bind"] = [bad]
            self.assertRaises(ValueError, dashboard.binds, self.c)
        self.c["dashboard"]["bind"] = []
        self.assertRaises(ValueError, dashboard.binds, self.c)

    def test_state_and_page(self):
        util.save("colony.json", {"peers": {"a1" * 32: {"hour": [], "last": 5}},
                                  "pending": {"ab12": {"at": 1, "rec": {"r": "test", "svc": "sshd", "ind": ["port:22"]}}},
                                  "reports": {"45.155.205.7": [[time.time(), "a1" * 32]]}})
        util.save("blocks.json", {"45.155.205.7": {"until": 9, "reason": "r", "source": "local", "fw": "ufw"}})
        util.save("releases.json", {"lnd": {"seen": ["v1"], "latest": {"tag": "v1", "url": "u", "urgent": True}}})
        tr = mock.Mock()
        tr.ids.side_effect = RuntimeError("wn down")               # one broken part must not blank the page
        with mock.patch.object(dashboard, "Transport", return_value=tr), \
                mock.patch.object(dashboard.chat.Owner, "status", return_value="ok"), \
                mock.patch.object(dashboard.chat.Owner, "alerts", return_value="none"):
            s = json.loads(json.dumps(dashboard.state(self.c)))
        self.assertEqual((s["latch"], s["status"], s["groups"]), ("armed", "ok", []))
        self.assertTrue(s["owner"].startswith("npub1"))
        self.assertEqual(s["self"], "")
        self.assertEqual(s["blocks"][0]["ip"], "45.155.205.7")
        self.assertEqual(s["pending"], [{"id": "ab12", "text": "test · sshd · port:22"}])
        self.assertEqual((s["sentries"][0]["owners"], s["sentries"][0]["silent"]), ([], False))
        self.assertEqual(s["software"], [{"name": "lnd", "running": "", "tag": "v1", "url": "u", "urgent": True}])
        got = {}
        env = {"REQUEST_METHOD": "GET", "PATH_INFO": "/", "HTTP_HOST": HOST, "REMOTE_ADDR": "100.100.1.9"}
        dashboard._cfg = self.c
        body = b"".join(dashboard.app(env, lambda status, headers: got.update(status=status, h=dict(headers))))
        self.assertEqual(got["status"], "200 OK")
        nonce = got["h"]["Content-Security-Policy"].split("'nonce-")[1].split("'")[0]
        self.assertIn(f'<script nonce="{nonce}">'.encode(), body)
        self.assertNotIn(b"{{nonce}}", body)
        self.assertNotIn(b"innerHTML", body)


if __name__ == "__main__":
    unittest.main()
