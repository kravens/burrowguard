"""Tripwire checks: money, LNbits, integrity, evidence. Run: python3 -m unittest discover -s tests."""
import hashlib
import os
import sqlite3
import tempfile
import time
import unittest
from unittest import mock

from helpers import fresh_state, cfg
from burrowguard import tripwire, util


class TripwireTest(unittest.TestCase):
    def setUp(self):
        fresh_state()

    def test_net_outflow_and_ack(self):
        now = int(time.time())
        fake = {"listpayments": {"payments": [
            {"status": "SUCCEEDED", "creation_date": str(now - 60), "value_sat": "1600000", "fee_sat": "10",
             "payment_hash": "h1"},
            {"status": "FAILED", "creation_date": str(now - 60), "value_sat": "5000000", "fee_sat": "0"},
            {"status": "SUCCEEDED", "creation_date": str(now - 7200), "value_sat": "300000", "fee_sat": "0"},
            {"status": "SUCCEEDED", "creation_date": str(now - 90000), "value_sat": "7", "fee_sat": "0",
             "htlcs": [{"resolve_time_ns": str((now - 100) * 10**9)}]},   # hold invoice settled just now
            {"status": "IN_FLIGHT", "creation_date": str(now - 90000), "value_sat": "3", "fee_sat": "0"}]},
            "listinvoices": {"invoices": [
                {"state": "SETTLED", "settle_date": str(now - 30), "amt_paid_sat": "50000"},
                {"state": "OPEN", "settle_date": "0", "amt_paid_sat": "0"}]}}
        with mock.patch.object(tripwire, "lncli", lambda c, *a, **k: fake[a[0]]):
            self.assertEqual(tripwire.net_outflow(cfg(), now), {1: 1550020, 24: 1850020, "fees_1h": 10})
            util.save("acked.json", ["h1"])
            self.assertEqual(tripwire.net_outflow(cfg(), now), {1: -49990, 24: 250010, "fees_1h": 0})
        # Cut payment list raises (5.2)
        cut_fake = dict(fake, listpayments={"payments": fake["listpayments"]["payments"][:3]})
        with mock.patch.object(tripwire, "MAX_LIST", 3):
            with mock.patch.object(tripwire, "lncli", lambda c, *a, **k: cut_fake[a[0]]):
                with self.assertRaises(RuntimeError):
                    tripwire.net_outflow(cfg(), now)
            ok_fake = dict(fake, listpayments={"payments": fake["listpayments"]["payments"][:2]})
            with mock.patch.object(tripwire, "lncli", lambda c, *a, **k: ok_fake[a[0]]):
                self.assertIsInstance(tripwire.net_outflow(cfg(), now), dict)

    def test_balance(self):
        fake = {"walletbalance": {"total_balance": "100"}, "channelbalance": {"local_balance": {"sat": "1000"}},
                "pendingchannels": {"total_limbo_balance": "10",
                                    "pending_open_channels": [{"channel": {"local_balance": "5"}}]}}
        with mock.patch.object(tripwire, "lncli", lambda c, *a: fake[a[0]]):
            self.assertEqual(tripwire.balance_total(cfg()), 1115)
        # A cooperative close in the mempool: in limbo and already in the wallet's unconfirmed balance.
        close = {"walletbalance": {"total_balance": "2100", "unconfirmed_balance": "2000"},
                 "channelbalance": {"local_balance": {"sat": "0"}},
                 "pendingchannels": {"total_limbo_balance": "2000", "waiting_close_channels": [
                     {"closing_txid": "aa" * 32, "limbo_balance": "2000"}]},
                 "listunspent": {"utxos": [{"amount_sat": "1990", "outpoint": {"txid_str": "aa" * 32}},
                                           {"amount_sat": "7", "outpoint": "bb" * 32 + ":0"}]}}
        with mock.patch.object(tripwire, "lncli", lambda c, *a: close[a[0]]):
            self.assertEqual(tripwire.balance_total(cfg()), 2110)
        st, now = {}, 10_000_000
        tripwire.balance_drop(st, 5_000_000, now - 7200)
        tripwire.balance_drop(st, 4_000_000, now - 1800)
        self.assertEqual(tripwire.balance_drop(st, 3_000_000, now), {1: 1_000_000, 24: 2_000_000})

    def test_lnbits(self):
        now = int(time.time())
        with tempfile.TemporaryDirectory() as td:
            db = sqlite3.connect(f"{td}/db")
            self.addCleanup(db.close)
            db.executescript("""CREATE TABLE system_settings (id TEXT, value TEXT, tag TEXT);
                CREATE TABLE wallets (id TEXT, name TEXT, user TEXT, adminkey TEXT, inkey TEXT);
                CREATE TABLE apipayments (checking_id TEXT, amount INT, wallet_id TEXT, status TEXT, time REAL);
                INSERT INTO system_settings VALUES ('super_user', '"su"', ''), ('lnbits_admin_users', '["ad"]', ''),
                  ('lnbits_wallet_limit_daily_max_withdraw', '2100000', '');
                INSERT INTO wallets VALUES ('w_su', 'admin', 'su', 'K', 'I'), ('w_fee', 'fees', 'x', 'K', 'I'),
                  ('w_u', 'alice', 'u', 'K', 'I');""")
            with open(f"{td}/env", "w") as f:
                f.write('LNBITS_SERVICE_FEE_WALLET="w_fee"\nLNBITS_WALLET_LIMIT_DAILY_MAX_WITHDRAW=1000000\n')
            c = cfg(lnbits__db=f"{td}/db", lnbits__env=f"{td}/env")

            def pay(w, sats, status="success"):
                db.execute("INSERT INTO apipayments VALUES ('c', ?, ?, ?, ?)", (-sats * 1000, w, status, now - 60))
                db.commit()
            st = {}
            pay("w_u", 1_900_000)
            self.assertEqual(tripwire.lnbits_check(c, now, st), (None, []))
            pay("w_fee", 60_000)
            r, a = tripwire.lnbits_check(c, now, st)
            self.assertTrue(r is None and len(a) == 1 and "Was this you" in a[0])
            self.assertEqual(tripwire.lnbits_check(c, now, st), (None, []))  # once per hour
            db.execute("UPDATE wallets SET user = 'attacker' WHERE id = 'w_u'")
            db.commit()
            self.assertIn("owner or keys", tripwire.lnbits_check(c, now, st)[0])
            db.execute("UPDATE wallets SET user = 'u' WHERE id = 'w_u'")
            db.execute("DELETE FROM apipayments WHERE wallet_id != 'w_u'")
            db.commit()
            st = {}
            pay("w_u", 300_000)  # 2.2M today > 2.1M limit
            r = tripwire.lnbits_check(c, now, st)[0]
            self.assertTrue(r and "bypassed" in r and "alice" in r and "w_u" not in r, r)
            # FIFO at env path must return immediately and still read DB limit
            os.remove(f"{td}/env")
            os.mkfifo(f"{td}/env")
            t0 = time.monotonic()
            r = tripwire.lnbits_check(c, now, {})[0]
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertTrue(r and "bypassed" in r, r)
            db.execute("DELETE FROM apipayments")
            db.commit()
            pay("w_su", 350_000)
            self.assertIn("owner wallets", tripwire.lnbits_check(c, now, {})[0])
            # Hostile recursive CTE view must be interrupted by progress handler
            hdb = sqlite3.connect(f"{td}/hostile")
            self.addCleanup(hdb.close)
            hdb.executescript("""CREATE TABLE system_settings (id TEXT, value TEXT, tag TEXT);
                CREATE TABLE apipayments (checking_id TEXT, amount INT, wallet_id TEXT, status TEXT, time REAL);
                CREATE VIEW wallets AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c)
                SELECT CAST(x AS TEXT) AS id, 'n' AS name, 'u' AS user, 'k' AS adminkey, 'i' AS inkey FROM c;""")
            hdb.commit()
            hc = cfg(lnbits__db=f"{td}/hostile", lnbits__env=f"{td}/noenv")
            t0 = time.monotonic()
            with mock.patch.object(tripwire, "SQLITE_TIMEOUT", 0.2):
                with self.assertRaises(sqlite3.OperationalError):
                    tripwire.lnbits_check(hc, now, {})
            self.assertLess(time.monotonic() - t0, 1.0)

    def test_sqlite_release(self):
        import stat
        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "db")
            open(db_path, "w").close()
            shm = db_path + "-shm"
            open(shm, "w").close()
            os.chmod(shm, 0o600)
            other_uid = os.geteuid() + 1
            fake_stat = mock.Mock(st_uid=other_uid, st_gid=1234, st_mode=0o104777)
            with mock.patch.object(tripwire.os, "stat", return_value=fake_stat), \
                 mock.patch.object(tripwire.os, "fchown") as fchown:
                tripwire._sqlite_release(db_path)
            fchown.assert_called_once()
            self.assertEqual(fchown.call_args[0][1:], (other_uid, 1234))
            self.assertEqual(stat.S_IMODE(os.stat(shm).st_mode), 0o666)
            # Symlink at -shm must not touch the victim
            victim = os.path.join(td, "victim")
            open(victim, "w").close()
            os.chmod(victim, 0o600)
            os.remove(shm)
            os.symlink(victim, shm)
            with mock.patch.object(tripwire.os, "stat", return_value=fake_stat), \
                 mock.patch.object(tripwire.os, "fchown") as fchown:
                tripwire._sqlite_release(db_path)
            fchown.assert_not_called()
            self.assertEqual(stat.S_IMODE(os.stat(victim).st_mode), 0o600)

    def test_file_hashes(self):
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(f"{td}/x.service.d")
            with open(f"{td}/x.service.d/override.conf", "w") as f:
                f.write("ExecStartPre=/bin/evil")
            os.symlink("/etc/x.service", f"{td}/x.service")
            fifo = f"{td}/pipe"
            os.mkfifo(fifo)
            c = cfg(integrity__files=[], integrity__dirs=[td], integrity__home_authorized_keys=False)
            cache = {}
            t0 = time.monotonic()
            h = tripwire.file_hashes(c, cache)
            self.assertLess(time.monotonic() - t0, 1.0)
            self.assertNotIn(fifo, h)
            self.assertEqual(h[f"{td}/x.service.d/override.conf"], hashlib.sha256(b"ExecStartPre=/bin/evil").hexdigest())
            self.assertEqual(h[f"{td}/x.service"], "link:/etc/x.service")
            with open(f"{td}/x.service.d/override.conf", "w") as f:
                f.write("ExecStartPre=/bin/evil2")  # same size: ctime/mtime still change
            self.assertNotEqual(tripwire.file_hashes(c, cache)[f"{td}/x.service.d/override.conf"],
                                h[f"{td}/x.service.d/override.conf"])
            # Over-size file returns unhashed:... and changes when touched
            big = f"{td}/big"
            with open(big, "wb") as f:
                f.write(b"a" * 100)
            with mock.patch.object(tripwire, "HASH_MAX", 10):
                h1 = tripwire.file_hashes(c, {})[big]
                self.assertTrue(h1.startswith("unhashed:"), h1)
                os.utime(big, (time.time() + 10, time.time() + 10))
                h2 = tripwire.file_hashes(c, {})[big]
                self.assertTrue(h2.startswith("unhashed:"), h2)
                self.assertNotEqual(h1, h2)
            # Growing file: read only up to the size reported by fstat
            real_fstat = os.fstat
            def smaller_fstat(fd):
                st = real_fstat(fd)
                return mock.Mock(st_mode=st.st_mode, st_size=5, st_mtime_ns=st.st_mtime_ns,
                                 st_ctime_ns=st.st_ctime_ns, st_ino=st.st_ino)
            with mock.patch.object(tripwire.os, "fstat", side_effect=smaller_fstat):
                h3 = tripwire.file_hashes(c, {})[big]
            self.assertEqual(h3, hashlib.sha256(b"a" * 5).hexdigest())

    def test_towers(self):
        def tower(*infos):  # lnd 0.18+ fills the deprecated top-level fields too
            return {"pubkey": "02aa", "addresses": ["1.2.3.4:9911"], "active_session_candidate": True,
                    "num_sessions": infos[0][1], "sessions": [], "session_info": [
                        {"active_session_candidate": a, "num_sessions": n, "sessions": [], "policy_type": p}
                        for (a, n), p in zip(infos, ("LEGACY", "ANCHOR", "TAPROOT"))]}
        out = {"towers": [tower((True, 0), (True, 2)),   # sessions under one policy: counts
                          tower((True, 0), (False, 0)),  # candidate that never answered: does not
                          tower((False, 3))]}            # removed tower keeps its old sessions: does not
        for got, n in ((out, 1), ({"towers": []}, 0), ({}, 0)):
            with mock.patch.object(tripwire, "lncli", lambda c, *a, **k: got):
                self.assertEqual(tripwire.towers(cfg()), n)
        with mock.patch.object(tripwire, "lncli", side_effect=RuntimeError("wtclient not active")):
            self.assertIsNone(tripwire.towers(cfg()))
            self.assertEqual(tripwire.tower_line(cfg()), "Watchtowers: unknown (lnd unreadable or wtclient off).")
        with mock.patch.object(tripwire, "towers", return_value=0):
            self.assertIn("none with sessions. While lnd is down nothing answers", tripwire.tower_line(cfg()))
        with mock.patch.object(tripwire, "towers", return_value=2):
            self.assertIn("2 with sessions", tripwire.tower_line(cfg()))

    def test_exposed(self):
        socks = ["0.0.0.0:8080 lnd", "127.0.0.1:10009 lnd", "[::]:8332 bitcoind", "100.70.1.2:3000 node",
                 "45.155.205.4:10009 lnd", "0.0.0.0:9735 lnd"]
        self.assertEqual(tripwire.exposed(cfg(), socks),
                         ["8080 (lnd) on 0.0.0.0", "8332 (bitcoind) on ::", "10009 (lnd) on 45.155.205.4"])
