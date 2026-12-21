"""Release notifications. Run: python3 -m unittest discover -s tests."""
import unittest
from unittest import mock

from helpers import fresh_state, cfg
from burrowguard import releases, util


def rel(tag, body="", **k):
    return {"tag_name": tag, "name": f"lnd {tag}", "body": body, "published_at": "2026-12-01T00:00:00Z", **k}


class ReleasesTest(unittest.TestCase):
    def setUp(self):
        fresh_state()
        self.c = cfg(releases__repos={"lnd": "lightningnetwork/lnd"})
        util.save("versions.json", {"lnd": "0.21.6-beta"})

    def check(self, rels):
        with mock.patch.object(releases.notify, "owner") as owner:
            out = releases.check(self.c, fetch=lambda repo: rels)
        self.assertEqual(len(out), owner.call_count)
        return out

    def test_first_run_records_then_new_tags_notify_once(self):
        old = [rel("v0.21.6-beta"), rel("v0.21.5-beta")]
        self.assertEqual(self.check(old), [])                      # first sight: nothing to tell
        self.assertEqual(self.check(old), [])
        new = rel("v0.22.0-beta", "Fixes a vulnerability. https://evil.example/x " + "y" * 600)
        out = self.check([new, rel("v0.22.0-beta.rc1", prerelease=True), rel("v9", draft=True)] + old)
        self.assertEqual(len(out), 1)
        self.assertIn("lnd v0.22.0-beta released ⚠️", out[0])
        self.assertIn("You run lnd 0.21.6-beta.", out[0])
        self.assertIn("github.com/lightningnetwork/lnd/releases/tag/v0.22.0-beta", out[0])
        self.assertNotIn("evil.example", out[0])                   # links in the notes are masked
        self.assertLess(len(out[0]), 800)
        self.assertEqual(self.check([new] + old), [])              # told once
        self.assertEqual(len(self.check([rel("v0.21.7-beta"), new] + old)), 1)  # a backport after it
        latest = util.load("releases.json", {})["lnd"]["latest"]
        self.assertEqual((latest["tag"], latest["urgent"]), ("v0.21.7-beta", False))

    def test_bad_input_and_failures(self):
        self.check([rel("v1")])
        hostile = [rel("v2\n📦 fake"), rel("../../x"), {"tag_name": 5}, "junk", rel("v" * 61)]
        self.assertEqual(self.check(hostile), [])                  # tags that are not plain are dropped
        self.assertEqual(self.check({"message": "rate limited"}), [])
        with mock.patch.object(releases.notify, "owner") as owner:
            self.assertEqual(releases.check(self.c, fetch=mock.Mock(side_effect=OSError("down"))), [])
            self.c["releases"]["repos"] = {"x": "not a repo", "y": "a/b/../c"}
            fetch = mock.Mock()
            self.assertEqual(releases.check(self.c, fetch=fetch), [])
            fetch.assert_not_called()                              # only owner/name reaches the URL
            self.c["releases"]["enabled"] = False
            self.assertEqual(releases.check(self.c, fetch=fetch), [])
            owner.assert_not_called()
        self.c = cfg(releases__repos={"lnd": "lightningnetwork/lnd"})
        many = [rel(f"v3.{i}") for i in range(10)]
        self.assertEqual(len(self.check(many)), releases.MAX_PER_RUN)
        self.assertEqual(self.check(many), [])                     # the rest are not sent later either


if __name__ == "__main__":
    unittest.main()
