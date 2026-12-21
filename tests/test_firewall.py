"""Firewall blocks, expiry, the nft table and trip port closure. Run: python3 -m unittest discover -s tests."""
import time
import unittest
from unittest import mock

from helpers import fresh_state, cfg
from burrowguard import firewall, util


class FirewallTest(unittest.TestCase):
    def setUp(self):
        fresh_state()

    def test_why_not(self):
        c = cfg(network__never_block=["185.220.101.0/24"])
        w = lambda ip: firewall.why_not(c, ip, peers={"45.155.205.10"})
        self.assertIsNone(w("45.155.205.9"))
        for ip in ("10.1.1.1", "100.100.1.1", "127.0.0.1", "fd7a:115c:a1e0::1", "185.220.101.7", "45.155.205.10",
                   "not-an-ip", "0.0.0.0"):
            self.assertIsNotNone(w(ip), ip)
        self.assertEqual(firewall.allow("10.0.0.1"), (False, "not a public address"))
        self.assertEqual(firewall.allow("::ffff:45.155.205.9"), (True, ""))  # unblocked for good by the owner
        self.assertIn("protected", w("45.155.205.9"))
        util.save("blocks.json", {"45.155.205.8": {"until": 9e9, "reason": "r", "source": "local", "fw": "ufw"}})
        with mock.patch.object(firewall, "_ok", return_value=False):          # ufw refuses: say so
            self.assertIn("firewall command failed", firewall.allow("45.155.205.8")[1])
        firewall.disallow("45.155.205.9")
        self.assertIsNone(w("45.155.205.9"))

    def test_ufw_checked_locked_and_capped(self):
        c = cfg(network__firewall="ufw", contain__close_ports=[8080, 10009])
        with mock.patch.object(firewall, "connected_peers", return_value=set()):
            with mock.patch.object(firewall, "_ok", return_value=False):
                ok, why = firewall.block(c, "45.155.205.7", 3600, "test", "local")
                self.assertFalse(ok)
                self.assertIn("failed", why)
                self.assertEqual(util.load("blocks.json", {}), {})
                self.assertEqual(firewall.ports(c, close=True), ("ufw", []))
            with mock.patch.object(firewall, "_ok", return_value=True) as ok_mock:
                self.assertEqual(firewall.block(c, "45.155.205.7", 3600, "test", "local"), (True, ""))
                self.assertIn("45.155.205.7", util.load("blocks.json", {}))
                calls = ok_mock.call_count
                self.assertEqual(firewall.block(c, "45.155.205.7", 3600, "test", "local"), (True, ""))
                self.assertEqual(ok_mock.call_count, calls)  # repeat block issues no command
            future = time.time() + 7200
            with mock.patch.object(firewall, "_ok", return_value=False):
                self.assertEqual(firewall.expire(future), [])
                self.assertIn("45.155.205.7", util.load("blocks.json", {}))
            with mock.patch.object(firewall, "_ok", return_value=True):
                self.assertEqual(firewall.expire(future), ["45.155.205.7"])
                self.assertEqual(util.load("blocks.json", {}), {})
            # Cap at MAX_BLOCKS
            with mock.patch.object(firewall, "MAX_BLOCKS", 2), \
                 mock.patch.object(firewall, "_ok", return_value=True) as ok_mock:
                self.assertTrue(firewall.block(c, "45.155.205.1", 3600, "t", "local")[0])
                self.assertTrue(firewall.block(c, "45.155.205.2", 3600, "t", "local")[0])
                calls = ok_mock.call_count
                ok, why = firewall.block(c, "45.155.205.3", 3600, "t", "local")
                self.assertFalse(ok)
                self.assertEqual(why, "block table full")
                self.assertEqual(ok_mock.call_count, calls)

    def test_nft_sync_and_ports(self):
        c = cfg(network__firewall="nft", contain__close_ports=[8080, 10009])
        scripts = []
        def fake_ok(cmd, input=None):
            scripts.append((cmd, input))
            return True
        with mock.patch.object(firewall, "connected_peers", return_value=set()), \
             mock.patch.object(firewall, "_ok", side_effect=fake_ok):
            self.assertTrue(firewall.block(c, "45.155.205.7", 3600, "t", "local")[0])
            self.assertTrue(firewall.block(c, "2a01:4f8::1", 7200, "t", "local")[0])
            last = scripts[-1][1]
            self.assertIn("delete table inet burrowguard", last)
            self.assertIn("45.155.205.7", last)
            self.assertIn("2a01:4f8::1", last)
            # Expire first entry, second remains and re-syncs
            scripts.clear()
            self.assertEqual(firewall.expire(time.time() + 4000), ["45.155.205.7"])
            self.assertEqual(len(scripts), 1)
            self.assertNotIn("45.155.205.7", scripts[0][1])
            self.assertIn("2a01:4f8::1", scripts[0][1])
            # Nothing ran out: no command. restore() loads the table again (reboot, ruleset flush).
            scripts.clear()
            self.assertEqual(firewall.expire(time.time() + 4001), [])
            self.assertEqual(scripts, [])
            firewall.restore(c)
            self.assertEqual(len(scripts), 1)
            self.assertIn("2a01:4f8::1", scripts[0][1])
            # A failed sync keeps the expired block for the next run
            with mock.patch.object(firewall, "_ok", return_value=False):
                self.assertEqual(firewall.expire(time.time() + 9000), [])
            self.assertIn("2a01:4f8::1", util.load("blocks.json", {}))
            # Trip ports script drops all outside traffic (no ct state new) and is idempotent
            scripts.clear()
            self.assertEqual(firewall.ports(c, close=True), ("nft", [8080, 10009]))
            self.assertNotIn("ct state new", scripts[0][1])
            self.assertIn("delete table inet burrowguard_trip", scripts[0][1])
            self.assertIn("iif lo accept;", scripts[0][1])
