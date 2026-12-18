"""The tripwire run end to end, latching and containment. Run: python3 -m unittest discover -s tests."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import fresh_state, cfg
from burrowguard import chat, detect, firewall, tripwire


class RunOnceTest(unittest.TestCase):
    """The tripwire run end to end, with lncli, White Noise and systemd faked."""

    def setUp(self):
        fresh_state()
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        self.c = cfg(lnd__trip_drop_1h=1000, detect__nginx_dir=d, detect__bitcoind_log=f"{d}/x",
                     detect__lnd_log=f"{d}/y", integrity__files=[], integrity__dirs=[d],
                     integrity__home_authorized_keys=False, contain__spend_units=["lnbits"],
                     contain__close_ports=[], network__firewall="none")
        self.wallet = 10_000
        self.fake = {"listpayments": {"payments": []}, "listinvoices": {"invoices": []},
                     "channelbalance": {"local_balance": {"sat": "0"}}, "pendingchannels": {},
                     "getinfo": {"block_height": 100}, "listchaintxns": {"transactions": []},
                     "listmacaroonids": {"root_key_ids": ["0"]}}
        self.sent = []
        self.subproc = mock.patch.object(tripwire.subprocess, "run", return_value=mock.Mock(returncode=0)).start()
        for target, kw in ((tripwire, dict(lncli=lambda c, *a, **k: self.lncli(*a))),
                           (tripwire, dict(unit_active=lambda u: False, listeners=lambda: [],
                                           evidence=lambda c, r, d: None)),
                           (detect, dict(journal=lambda *a, **k: ([], None))),
                           (tripwire.notify, dict(owner=lambda c, text, **k: self.sent.append(text) or True))):
            for name, val in kw.items():
                p = mock.patch.object(target, name, val)
                p.start()
        tr = mock.Mock()
        tr.ids.return_value = {"account": "99" * 32, "owner_group": "0a" * 16, "colony_groups": []}
        mock.patch.object(tripwire, "Transport", return_value=tr).start()
        self.addCleanup(mock.patch.stopall)

    def lncli(self, *a):
        return {"walletbalance": {"total_balance": str(self.wallet)}}.get(a[0]) or self.fake[a[0]]

    def test_balance_drop_trips_once(self):
        tripwire.run_once(self.c)
        self.assertFalse(os.path.exists(tripwire.LATCH))
        self.wallet = 5_000
        tripwire.run_once(self.c)
        self.assertTrue(os.path.exists(tripwire.LATCH))
        self.assertIn("TRIPWIRE FIRED", self.sent[0])
        self.assertIn("dropped 5,000 sats", self.sent[0])
        tripwire.run_once(self.c)
        self.assertEqual(sum("TRIPWIRE FIRED" in m for m in self.sent), 1)  # latched: no second trip

    def test_owner_told_before_evidence(self):
        order = []
        with mock.patch.object(tripwire, "evidence", side_effect=lambda c, r, d: order.append("evidence")), \
             mock.patch.object(tripwire.notify, "owner", side_effect=lambda c, t, **k: order.append("notify") or True):
            tripwire.trip(self.c, "test trip")
        self.assertEqual(order, ["notify", "evidence"])
        fresh_state()
        self.sent.clear()
        with mock.patch.object(tripwire, "evidence", side_effect=RuntimeError("boom")):
            tripwire.trip(self.c, "test trip 2")
        self.assertEqual(len(self.sent), 1)
        self.assertIn("TRIPWIRE FIRED", self.sent[0])

    def test_observe_mode_never_latches(self):
        c = dict(self.c, contain=dict(self.c["contain"], mode="observe"))
        tripwire.run_once(c)
        self.wallet = 5_000
        tripwire.run_once(c)
        self.assertEqual(sum("TRIPWIRE FIRED" in m for m in self.sent), 1)
        self.assertFalse(os.path.exists(tripwire.LATCH))
        self.assertTrue(os.path.exists(tripwire.OBSERVED))
        tripwire.run_once(c)
        self.assertEqual(sum("TRIPWIRE FIRED" in m for m in self.sent), 1)
        tripwire.rearm(c)
        self.assertFalse(os.path.exists(tripwire.OBSERVED))

    def test_inactive_spend_units_still_masked(self):
        c = dict(self.c, contain=dict(self.c["contain"], spend_units=["lnbits", "rtl"]))
        self.subproc.reset_mock()
        tripwire.trip(c, "mask all")
        cmds = [call.args[0] for call in self.subproc.call_args_list]
        self.assertIn(["systemctl", "mask", "--runtime", "--now", "lnbits"], cmds)
        self.assertIn(["systemctl", "mask", "--runtime", "--now", "rtl"], cmds)

    def test_latched_run_masks_inactive_units(self):
        with open(tripwire.LATCH, "w") as f:
            f.write("tripped\n")
        self.subproc.reset_mock()
        tripwire.run_once(self.c)
        cmds = [call.args[0] for call in self.subproc.call_args_list]
        self.assertIn(["systemctl", "mask", "--runtime", "--now", "lnbits"], cmds)

    def test_contain_verb_reports_latched_trip(self):
        tr = mock.Mock()
        tr.ids.return_value = {"account": "99" * 32, "owner_group": "0a" * 16, "colony_groups": []}
        c = dict(self.c, contain=dict(self.c["contain"], mode="observe"))
        o = chat.Owner(c, tr)
        self.assertIn("Observe mode", o.verb("contain", []))
        self.assertIn("rearm", o.verb("contain", []))
        self.assertEqual(sum("TRIPWIRE FIRED" in m for m in self.sent), 1)

    def test_owner_status_latch_states(self):
        tr = mock.Mock()
        tr.ids.return_value = {"account": "99" * 32, "owner_group": "0a" * 16, "colony_groups": []}
        c = dict(self.c, lnd=dict(self.c["lnd"], enabled=False))
        o = chat.Owner(c, tr)
        with mock.patch.object(chat, "run", return_value="inactive\n"):
            self.assertIn("Tripwire: armed", o.status())
            with open(tripwire.OBSERVED, "w") as f:
                f.write("2026-01-01 test obs\n")
            self.assertIn("Observe mode, would have tripped: 2026-01-01 test obs", o.status())
            with open(tripwire.LATCH, "w") as f:
                f.write("2026-01-01 test trip\n")
            self.assertIn("TRIPPED: 2026-01-01 test trip", o.status())

    def test_latched_nft_restores_ports_and_block_ttl_text(self):
        c = dict(self.c, network=dict(self.c["network"], firewall="nft"),
                 contain=dict(self.c["contain"], close_ports=[8080]),
                 colony=dict(self.c["colony"], block_ttl=7200))
        with open(tripwire.LATCH, "w") as f:
            f.write("tripped\n")
        finding = dict(rule="ssh-bruteforce", severity="medium", service="sshd", ip="45.155.205.7",
                       indicators=[], count=20, window=600, share="never", block=True, detail="ssh")
        with mock.patch.object(firewall, "ports", return_value=("nft", [8080])) as ports_m, \
             mock.patch.object(firewall, "block", return_value=(True, "")), \
             mock.patch.object(firewall, "expire", return_value=[]), \
             mock.patch.object(detect.Detector, "run", return_value=[finding]):
            tripwire.run_once(c)
        ports_m.assert_called_once_with(c, close=True)
        self.assertTrue(any("blocked 2h" in m for m in self.sent), self.sent)

    def test_blind_trips_only_while_lnd_runs(self):
        self.fake["listpayments"] = None  # lncli output unreadable
        for _ in range(3):
            tripwire.run_once(self.c)
        self.assertFalse(os.path.exists(tripwire.LATCH))  # lnd inactive: maintenance, not an attack
        with mock.patch.object(tripwire, "unit_active", lambda u: u == "lnd"):
            fresh_state()
            for _ in range(3):
                tripwire.run_once(self.c)
        self.assertTrue(os.path.exists(tripwire.LATCH))
        self.assertIn("Tripwire blind", self.sent[-1])
