"""Log signatures and the detector's caps. Run: python3 -m unittest discover -s tests."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

from helpers import cfg
from burrowguard import detect


class DetectTest(unittest.TestCase):
    def test_ssh_regexes(self):
        m = detect.SSH_FAIL.search("Invalid user root from 185.220.101.9 from 45.155.205.5 port 52211")
        self.assertEqual(m.group(1), "45.155.205.5")
        m = detect.SSH_FAIL.search("Failed password for invalid user x from 185.220.101.9 port 22 ssh2")
        self.assertEqual(m.group(1), "185.220.101.9")
        self.assertIsNone(detect.SSH_FAIL.search("Failed password for root from 185.220.101.9 port 22 ssh2 junk"))
        m = detect.SSH_OK.search("Accepted publickey for admin from 45.155.205.5 port 4 ssh2: ED25519 SHA256:abc")
        self.assertEqual(m.groups(), ("publickey", "admin", "45.155.205.5", "ED25519 SHA256:abc"))
        m = detect.SSH_OK.search(
            "Accepted publickey for admin from 45.155.205.5 port 4 ssh2: ED25519-CERT SHA256:x ID y (serial 0) CA ED25519 SHA256:ca")
        self.assertEqual(m.groups(), ("publickey", "admin", "45.155.205.5", "ED25519-CERT SHA256:x"))
        self.assertIsNone(detect.SSH_OK.search("x Accepted password for a from 1.2.3.4 port 1 ssh2"))

    def test_journal_splits_on_lf_only(self):
        fake = mock.Mock(returncode=0, stdout="a\u2028b\n-- cursor: c\n")
        with mock.patch.object(detect.subprocess, "run", return_value=fake):
            self.assertEqual(detect.journal(0), (["a\u2028b"], "c"))

    def test_detector(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        c = cfg(detect__nginx_dir=d, detect__bitcoind_log=os.path.join(d, "debug.log"),
                detect__lnd_log=os.path.join(d, "lnd.log"), detect__nginx_client_ip="tcp",
                detect__ssh_fail_threshold=3, detect__web_probe_threshold=2)
        log = os.path.join(d, "access.log")
        open(log, "w").close()
        st = {}
        journal = ["Failed password for root from 185.220.101.9 port 22 ssh2"] * 3 + \
                  ["Failed password for root from 10.0.0.5 port 22 ssh2"] * 9 + \
                  ["Accepted password for admin from 45.155.205.50 port 5 ssh2"]
        with mock.patch.object(detect, "journal", return_value=(journal, "c1")):
            detect.Detector(c, st).run(0)  # first run: sets log offsets, reads no old nginx lines
            with open(log, "a") as f:
                for p in ("/.env", "/.git/config", "/v1/getinfo"):
                    f.write(f'45.155.205.9 - - [18/Dec/2026:10:00:00 +0000] "GET {p} HTTP/1.1" 404 0 "-" "x"\n')
                f.write('45.155.205.9 - - [18/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 200 9 "-" "x"\n')
            st["cooldown"] = {}
            found = {(f["rule"], f["ip"]) for f in detect.Detector(c, st).run(0)}
        self.assertIn(("ssh-bruteforce", "185.220.101.9"), found)
        self.assertNotIn(("ssh-bruteforce", "10.0.0.5"), found)  # trusted LAN
        self.assertIn(("ssh-login", "45.155.205.50"), found)
        self.assertIn(("web-exploit-probe", "45.155.205.9"), found)
        self.assertIn(("lnd-rest-probe", "45.155.205.9"), found)
        self.assertIn(("web-exploit-success", "45.155.205.9"), found)

    def test_proxied_nginx_never_names_an_ip(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        c = cfg(detect__nginx_dir=d, detect__nginx_client_ip="proxy", detect__web_probe_threshold=1,
                detect__bitcoind_log="/nonexistent", detect__lnd_log="/nonexistent")
        log = os.path.join(d, "access.log")
        open(log, "w").close()
        st = {}
        with mock.patch.object(detect, "journal", return_value=([], None)):
            detect.Detector(c, st).run(0)
            with open(log, "a") as f:
                f.write('45.155.205.9 - - [18/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"\n')
                f.write('45.155.205.9 - - [18/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 200 9 "-" "x"\n')
            found = detect.Detector(c, st).run(0)
        self.assertEqual([(f["rule"], f["ip"], f["block"]) for f in found],
                         [("web-exploit-success", None, False), ("web-exploit-probe", None, False)])

    def test_caps(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        c = cfg(detect__nginx_dir=d, detect__nginx_client_ip="tcp", detect__web_probe_threshold=8,
                detect__bitcoind_log="/nonexistent", detect__lnd_log="/nonexistent")
        log = os.path.join(d, "access.log")
        open(log, "w").close()
        st = {}
        with mock.patch.object(detect, "journal", return_value=([], None)):
            detect.Detector(c, st, now=1000).run(0)
            with open(log, "a") as f:
                for _ in range(5000):
                    f.write('45.155.205.9 - - [18/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"\n')
                for i in range(3000):
                    ip = f"198.51.{i // 256}.{i % 256}"
                    f.write(f'{ip} - - [18/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"\n')
            found = detect.Detector(c, st, now=1000).run(0)
            self.assertLessEqual(len(st["events"]), detect.MAX_KEYS)
            self.assertTrue(all(len(v) <= detect.MAX_EVENTS for v in st["events"].values()))
            self.assertTrue(any(f["ip"] == "45.155.205.9" and f["rule"] == "web-exploit-probe" for f in found))
            # While cooling down, a later run adds no events for the busy address
            with open(log, "a") as f:
                f.write('45.155.205.9 - - [18/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"\n')
            detect.Detector(c, st, now=1060).run(0)
            self.assertNotIn("web-exploit-probe|45.155.205.9", st["events"])
        # Findings per run capped at MAX_FINDINGS, remainder fires in subsequent run
        st2 = {}
        d2 = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d2, True)
        c2 = cfg(detect__nginx_dir=d2, detect__nginx_client_ip="tcp", detect__web_probe_threshold=2,
                 detect__bitcoind_log="/nonexistent", detect__lnd_log="/nonexistent")
        log2 = os.path.join(d2, "access.log")
        open(log2, "w").close()
        with mock.patch.object(detect, "journal", return_value=([], None)):
            detect.Detector(c2, st2, now=2000).run(0)
            with open(log2, "a") as f:
                for i in range(100):
                    ip = f"198.51.100.{i + 1}"
                    for _ in range(2):
                        f.write(f'{ip} - - [18/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 0 "-" "x"\n')
            f1 = detect.Detector(c2, st2, now=2000).run(0)
            self.assertEqual(len(f1), detect.MAX_FINDINGS)
            f2 = detect.Detector(c2, st2, now=2060).run(0)
            self.assertEqual(len(f2), detect.MAX_FINDINGS)

    def test_read_new_rotation(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "x.log")
        with open(p, "w") as f:
            f.write("old\n")
        st = {}
        self.assertEqual(detect.read_new(p, st, "k"), [])
        with open(p, "a") as f:
            f.write("a\nb\npartial")
        self.assertEqual(detect.read_new(p, st, "k"), ["a", "b"])
        os.remove(p)
        with open(p, "w") as f:
            f.write("new\n")
        self.assertEqual(detect.read_new(p, st, "k"), ["new"])
