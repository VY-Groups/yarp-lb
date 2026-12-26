#!/usr/bin/env python3
"""Test the actual bounded persistence Lua against disposable Redis."""
import concurrent.futures
import hashlib
import pathlib
import re
import time
import unittest
import uuid

from test_atomic_quota import cli

SOURCE = pathlib.Path(__file__).resolve().parents[2] / "control-center" / "BoundedDistributedPersistence.cs"
SCRIPT = re.search(r'ResolveScript\s*=\s*"""(.*?)""";', SOURCE.read_text(), re.S).group(1)

def digest(value):
    return hashlib.sha256(value.encode()).hexdigest().upper()

class DistributedPersistence(unittest.TestCase):
    def setUp(self):
        self.prefix = "ci:persistence:" + uuid.uuid4().hex
        self.hash = self.prefix + ":bindings"
        self.expiry = self.prefix + ":expiry"

    def tearDown(self):
        cli("DEL", self.hash, self.expiry)

    def resolve(self, peer, destination, capacity=2, ttl=60000):
        return cli("EVAL", SCRIPT, "2", self.hash, self.expiry,
                   digest(peer), destination, str(capacity), str(ttl))

    def test_concurrent_first_writer_wins(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            replies = list(pool.map(lambda i: self.resolve("shared", "backend-" + str(i)), range(24)))
        self.assertEqual(sum(x.startswith("C:") for x in replies), 1)
        self.assertTrue(all(x.startswith(("C:", "E:")) for x in replies))
        self.assertEqual(len({x[2:] for x in replies}), 1)
        self.assertEqual(cli("ZCARD", self.expiry), "1")
        self.assertEqual(cli("HLEN", self.hash), "2")

    def test_concurrent_hard_capacity(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            replies = list(pool.map(lambda i: self.resolve(str(i), "backend", capacity=4), range(24)))
        self.assertEqual(replies.count("C:backend"), 4)
        self.assertEqual(replies.count("F"), 20)
        self.assertEqual(cli("ZCARD", self.expiry), "4")
        self.assertEqual(cli("HLEN", self.hash), "5")

    def test_fixed_expiry_cleanup_and_no_live_eviction(self):
        self.assertEqual(self.resolve("a", "one", capacity=1, ttl=1000), "C:one")
        score = cli("ZSCORE", self.expiry, digest("a"))
        self.assertEqual(self.resolve("a", "two", capacity=1, ttl=1000), "E:one")
        self.assertEqual(cli("ZSCORE", self.expiry, digest("a")), score)
        self.assertEqual(self.resolve("b", "two", capacity=1, ttl=1000), "F")
        deadline = time.monotonic() + 4
        while True:
            now = cli("TIME").splitlines()
            if int(now[0])*1000 + int(now[1])//1000 >= int(score):
                break
            self.assertLess(time.monotonic(), deadline)
            time.sleep(.05)
        self.assertEqual(self.resolve("b", "two", capacity=1, ttl=1000), "C:two")
        self.assertEqual(cli("HEXISTS", self.hash, digest("a")), "0")
        self.assertEqual(cli("ZCARD", self.expiry), "1")
        self.assertGreater(int(cli("PTTL", self.expiry)), 0)
        self.assertGreater(int(cli("PTTL", self.hash)), 0)

    def test_policy_mismatch_and_corrupt_index_refuse(self):
        self.assertEqual(self.resolve("a", "one"), "C:one")
        self.assertEqual(self.resolve("a", "two", capacity=3), "I")
        self.assertEqual(self.resolve("a", "two", ttl=70000), "I")
        cli("ZREM", self.expiry, digest("a"))
        self.assertEqual(self.resolve("b", "two"), "I")
        self.assertEqual(cli("HGET", self.hash, digest("a")), "one")

if __name__ == "__main__":
    unittest.main()
