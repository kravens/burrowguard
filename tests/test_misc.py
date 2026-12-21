"""Transport, daily review, AI backends, util and config. Run: python3 -m unittest discover -s tests."""
import json
import os
import sys
import tempfile
import time
import unittest
from unittest import mock

from helpers import STATE, fresh_state, cfg
from burrowguard import ai, config, review, transport, util


class TransportTest(unittest.TestCase):
    def test_wn_shapes(self):
        from burrowguard import transport
        a, b = "07" * 32, "47" * 32
        self.assertEqual(transport._whoami({"accounts": [{"account_id": a}]}), a)
        self.assertEqual(transport._whoami({"accounts": [{"account_id": a}, {"account_id": b}]}), "")
        line = json.dumps({"ok": True, "result": {"trigger": "MessageReceived", "type": "message", "message": {
            "message_id": "ff" * 32, "direction": "received", "group_id": "44" * 16, "from": b,
            "plaintext": "status", "kind": 9, "tags": [], "recorded_at": 1}}})
        ev = transport._wn_message(line, a)
        self.assertEqual((ev["sender"], ev["text"], ev["self"]), (b, "status", False))
        self.assertIsNone(transport._wn_message(line.replace("MessageReceived", "InitialMessage"), a))
        self.assertIsNone(transport._wn_message(line.replace('"kind": 9', '"kind": 7'), a))

    def test_owner_chat_is_remembered(self):
        home = tempfile.mkdtemp(dir=STATE)
        tr = transport.Transport({"transport": {**config.DEFAULTS["transport"], "home": home, "user": ""}})
        with mock.patch.object(tr, "do_group_create", return_value="0A" * 16) as create:
            self.assertEqual(tr.do_owner_chat("cd" * 32), "0A" * 16)
        create.assert_called_once_with("burrowguard", ["cd" * 32], "sentry ↔ owner")
        self.assertEqual(tr.do_ids()["owner_group"], "0a" * 16)
        self.assertEqual(os.stat(os.path.join(home, "notify.json")).st_mode & 0o777, 0o600)

    def test_allowlist_verifies_result(self):
        from burrowguard import transport
        acct, k1, k2 = "07" * 32, "11" * 32, "22" * 32
        tr = transport.Transport(cfg(transport__backend="wn-agent", transport__account=acct))
        # Fake that ignores removes: do_allowlist must raise
        held = {k1}
        def broken(req):
            if req["type"] == "allowlist_list":
                return {"items": [acct, *sorted(held)]}
            if req["type"] == "allowlist_add":
                held.add(req["welcomer_account_id_hex"])
            return {"ok": True}
        with mock.patch.object(tr, "_req", side_effect=broken):
            with self.assertRaises(transport.Error):
                tr.do_allowlist([k2])
        # Faithful fake: returns exact add/remove counts
        held = {k1}
        def faithful(req):
            if req["type"] == "allowlist_list":
                return {"items": [acct, *sorted(held)]}
            if req["type"] == "allowlist_add":
                held.add(req["welcomer_account_id_hex"])
            elif req["type"] == "allowlist_remove":
                held.discard(req["welcomer_account_id_hex"])
            return {"ok": True}
        with mock.patch.object(tr, "_req", side_effect=faithful):
            self.assertEqual(tr.do_allowlist([k2]), {"added": 1, "removed": 1})
        self.assertEqual(held, {k2})


class ReviewTest(unittest.TestCase):
    def setUp(self):
        fresh_state()

    def test_digest(self):
        import datetime as dt
        with tempfile.TemporaryDirectory() as td:
            ts = dt.datetime.now().strftime("%Y/%m/%d %H:%M:%S")
            with open(os.path.join(td, "site.error.log"), "w") as f:
                f.write(f"{ts} [error] upstream timed out\n")
            ufw_lines = (
                "kernel: [UFW BLOCK] IN=eth0 SRC=45.155.205.7 DST=1.2.3.4 PROTO=TCP SPT=5555 DPT=22\n"
                "kernel: [UFW BLOCK] IN=eth0 SRC=45.155.205.8 DST=1.2.3.4 PROTO=ICMP TYPE=8 CODE=0\n"
            )
            def fake_run(cmd, **kw):
                if "UFW BLOCK" in cmd:
                    return ufw_lines
                return ""
            c = cfg(lnd__enabled=False, detect__nginx_dir=td)
            with mock.patch.object(review, "run", side_effect=fake_run), \
                 mock.patch.object(review, "listeners", return_value=[]):
                out = review.digest(c)
        self.assertIn("1x PROTO=ICMP", out)
        self.assertIn("1x PROTO=TCP DPT=22", out)
        self.assertIn("## nginx site.error.log", out)


    def test_daily_tail_reports_towers(self):
        for enabled in (True, False):
            sent = []
            with mock.patch.object(review, "Transport"), mock.patch.object(review.colony, "versions"), \
                 mock.patch.object(review.colony, "heartbeat"), mock.patch.object(review, "digest", return_value=""), \
                 mock.patch.object(review, "tower_line", return_value="Watchtowers: 1 with sessions"), \
                 mock.patch.object(review.notify, "owner", side_effect=lambda c, m, **k: sent.append(m)):
                review.review(cfg(ai__enabled=False, lnd__enabled=enabled))
            self.assertEqual("Watchtowers: 1 with sessions" in sent[0], enabled)


class AITest(unittest.TestCase):
    SCHEMA = {"type": "object", "additionalProperties": False, "required": ["reply", "commands"],
              "properties": {"reply": {"type": "string"},
                             "commands": {"type": "array", "maxItems": 2, "items": {"type": "string"}}}}

    def test_check_and_parse(self):
        ok = {"reply": "fine", "commands": ["uptime"]}
        self.assertIsNone(ai.check(ok, self.SCHEMA))
        self.assertIn("missing", ai.check({"reply": "x"}, self.SCHEMA))
        self.assertIn("unexpected", ai.check(dict(ok, run="rm -rf /"), self.SCHEMA))
        self.assertIn("more than 2", ai.check(dict(ok, commands=["a", "b", "c"]), self.SCHEMA))
        self.assertIn("not string", ai.check(dict(ok, commands=[1]), self.SCHEMA))
        self.assertEqual(ai.parse_json('<think>hmm {no}</think>Sure:\n```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(ai.parse_json('noise {"a": {"b": 2}} trailing'), {"a": {"b": 2}})
        with self.assertRaises(RuntimeError):
            ai.parse_json("no json here")

    def test_check_url(self):
        ai.check_url("http://127.0.0.1:11434/v1")
        ai.check_url("http://192.168.1.20:1234/v1")
        ai.check_url("https://api.example.com/v1")
        with self.assertRaises(RuntimeError):
            ai.check_url("http://8.8.8.8/v1")
        with self.assertRaises(RuntimeError):
            ai.check_url("file:///etc/passwd")
        import socket
        mapped = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:8.8.8.8", 80, 0, 0))]
        with mock.patch.object(ai.socket, "getaddrinfo", return_value=mapped):
            with self.assertRaises(RuntimeError):
                ai.check_url("http://mapped.example/v1")

    def test_openai_compatible_endpoint(self):
        import http.server
        import threading
        seen = []
        answer = {"reply": "all quiet", "commands": []}

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, self.headers.get("Authorization"), body))
                out = json.dumps({"choices": [{"message": {"role": "assistant",
                                                           "content": "```json\n" + json.dumps(answer) + "\n```"}}]})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(out.encode())

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        key = os.path.join(util.STATE, "ai.key")
        with open(key, "w") as f:
            f.write("sk-test\n")
        c = cfg(ai__backend="openai", ai__url=f"http://127.0.0.1:{srv.server_port}/v1", ai__model="qwen3:32b",
                ai__api_key_file=key)
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9"}):
            self.assertEqual(ai.ask(c, "log line", "Review.", "system {n}", self.SCHEMA), answer)
        path, auth, body = seen[0]
        self.assertEqual((path, auth, body["model"]), ("/v1/chat/completions", "Bearer sk-test", "qwen3:32b"))
        self.assertEqual(body["response_format"]["json_schema"]["schema"], self.SCHEMA)
        self.assertNotIn("{n}", body["messages"][0]["content"])
        answer["commands"] = ["a", "b", "c"]  # a local model ignoring the schema is refused, not trusted
        with self.assertRaises(RuntimeError):
            ai.ask(c, "log line", "Review.", "system", self.SCHEMA)

    def test_command_backend(self):
        c = cfg(ai__backend="command", ai__user="", ai__workdir=os.path.join(util.STATE, "aiwd"),
                ai__command=[sys.executable, "-c", "import sys; d = sys.stdin.read(); "
                             "print('ok' if 'JSON Schema' in d else 'no'); print('{\"reply\": \"hi\", \"commands\": []}')"])
        self.assertEqual(ai.ask(c, "x", "t", "s", self.SCHEMA), {"reply": "hi", "commands": []})
        with self.assertRaises(ValueError):
            config._merge(config.load(), {"ai": {"nope": 1}})


class UtilTest(unittest.TestCase):
    def setUp(self):
        fresh_state()

    def test_save_fsyncs_and_load_logs_corrupt(self):
        with mock.patch.object(util.os, "fsync") as fsync:
            util.save("x.json", {})
        fsync.assert_called_once()
        with open(os.path.join(STATE, "x.json"), "w") as f:
            f.write("{")
        with mock.patch.object(util, "log") as log:
            self.assertEqual(util.load("x.json", 7), 7)
        log.assert_called_once()

    def test_open_regular(self):
        with tempfile.TemporaryDirectory() as td:
            reg = os.path.join(td, "f")
            with open(reg, "w") as f:
                f.write("hi")
            link = os.path.join(td, "l")
            os.symlink(reg, link)
            fifo = os.path.join(td, "p")
            os.mkfifo(fifo)
            f = util.open_regular(reg)
            self.assertIsNotNone(f)
            with f:
                self.assertEqual(f.read(), b"hi")
            self.assertIsNone(util.open_regular(link))
            t0 = time.monotonic()
            self.assertIsNone(util.open_regular(fifo))
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertIsNone(util.open_regular(td))


class ConfigTest(unittest.TestCase):
    def test_unknown_key(self):
        p = os.path.join(STATE, "c.toml")
        with open(p, "w") as f:
            f.write('[lnd]\ntrip_net_1h = 5\n[colony]\nshare = "ask"\n')
        c = config.load(p)
        self.assertEqual((c["lnd"]["trip_net_1h"], c["colony"]["share"], c["lnd"]["trip_net_24h"]),
                         (5, "ask", 3_000_000))
        with open(p, "w") as f:
            f.write('[lnd]\ntrip_net_1hh = 5\n')
        with self.assertRaises(ValueError):
            config.load(p)

    def test_no_lnd_defaults_without_lnd(self):
        p = os.path.join(STATE, "c.toml")
        with open(p, "w") as f:
            f.write('[lnd]\nenabled = false\n')
        c = config.load(p)
        self.assertEqual((list(c["releases"]["repos"]), list(c["versions"])), (["bitcoind"], ["bitcoind"]))
        with open(p, "w") as f:
            f.write('[lnd]\nenabled = false\n[releases]\nrepos = { lnd = "lightningnetwork/lnd" }\n')
        self.assertEqual(list(config.load(p)["releases"]["repos"]), ["lnd"])  # the owner's list stands
        self.assertIn("lnd", config.DEFAULTS["releases"]["repos"])           # the defaults are not touched

    def test_missing_config_raises(self):
        with self.assertRaises(OSError):
            config.load("/nonexistent/x.toml")

