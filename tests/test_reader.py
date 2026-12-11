"""Reader/validator tests: legal samples load, malformed ones are rejected
with byte offset and reason, and hostile structures cannot hang the parser."""

import threading
import time
import unittest

from mmdb.errors import MMDBError
from mmdb.reader import load
from policy.samples import build_samples


class ValidSampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = build_samples()

    def test_valid_samples_load(self):
        for name, info in self.samples.items():
            if info["expect"] != "ok":
                continue
            with self.subTest(sample=name):
                parsed = load(info["data"])
                self.assertGreater(len(parsed.entries), 0)
                self.assertEqual(parsed.metadata.binary_format_major, 2)
                self.assertEqual(parsed.metadata.binary_format_minor, 0)

    def test_28bit_records_and_pointer_reuse(self):
        parsed = load(self.samples["valid-v4-28bit"]["data"])
        self.assertEqual(parsed.metadata.record_size, 28)
        self.assertEqual(parsed.metadata.ip_version, 4)
        # pointer reuse actually happened in the data section
        self.assertGreater(parsed.pointer_count, 0)
        records = {plen and prefix: rec for prefix, plen, rec in parsed.entries}
        # 10.0.0.0/16 is one of the canonical A segments
        a_record = records[0x0A000000]
        self.assertEqual(a_record["country"], "CN")
        self.assertEqual(a_record["score"], 85)
        self.assertIs(a_record["active"], True)
        self.assertEqual(a_record["tags"]["segment"], "gold")

    def test_record_sizes(self):
        self.assertEqual(
            load(self.samples["valid-v4-24bit"]["data"]).metadata.record_size, 24)
        self.assertEqual(
            load(self.samples["valid-v4-28bit"]["data"]).metadata.record_size, 28)
        self.assertEqual(
            load(self.samples["valid-v4-32bit"]["data"]).metadata.record_size, 32)

    def test_ipv6_sample(self):
        parsed = load(self.samples["valid-v6-28bit"]["data"])
        self.assertEqual(parsed.metadata.ip_version, 6)
        self.assertEqual(parsed.max_depth, 128)
        prefixes = {prefix for prefix, _, _ in parsed.entries}
        # the IPv4-mapped network ::ffff:10.0.0.0/104 is present
        mapped = (0xFFFF << 32) | 0x0A000000
        self.assertIn(mapped, prefixes)


class MalformedSampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = build_samples()

    def test_malformed_samples_rejected_with_offset_and_reason(self):
        for name, info in self.samples.items():
            if info["expect"] != "error":
                continue
            with self.subTest(sample=name):
                with self.assertRaises(MMDBError) as ctx:
                    load(info["data"])
                err = ctx.exception
                self.assertIsInstance(err.offset, int)
                self.assertGreaterEqual(err.offset, 0)
                self.assertLessEqual(err.offset, len(info["data"]))
                self.assertTrue(err.reason)
                self.assertIn(info["reason"], err.reason)

    def test_cycle_reports_node(self):
        with self.assertRaises(MMDBError) as ctx:
            load(self.samples["bad-cycle"]["data"])
        self.assertIn("cycle", ctx.exception.reason)
        self.assertEqual(ctx.exception.offset, 0)

    def test_depth_reports_offset_of_record_slot(self):
        with self.assertRaises(MMDBError) as ctx:
            load(self.samples["bad-depth"]["data"])
        # node 32's left record slot: 32 nodes * 6 bytes (24-bit records)
        self.assertEqual(ctx.exception.offset, 32 * 6)
        self.assertIn("maximum depth", ctx.exception.reason)

    def test_truncation_reports_offset(self):
        data = self.samples["bad-truncated-tail"]["data"]
        with self.assertRaises(MMDBError) as ctx:
            load(data)
        self.assertIn("truncat", ctx.exception.reason)
        self.assertLess(ctx.exception.offset, len(data))

    def test_hostile_inputs_terminate_quickly(self):
        """Every malformed sample must be rejected promptly (no hangs)."""
        results = {}

        def hammer(name, blob):
            start = time.monotonic()
            try:
                load(blob)
            except MMDBError:
                pass
            results[name] = time.monotonic() - start

        threads = [
            threading.Thread(target=hammer, args=(n, i["data"]))
            for n, i in self.samples.items() if i["expect"] == "error"
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertFalse(any(t.is_alive() for t in threads),
                         "parser hung on a hostile sample")
        for name, elapsed in results.items():
            self.assertLess(elapsed, 5, f"parsing {name} took too long")

    def test_garbage_bytes(self):
        with self.assertRaises(MMDBError):
            load(b"\x00" * 100)
        with self.assertRaises(MMDBError):
            load(b"")
        with self.assertRaises(MMDBError):
            load(b"\xab\xcd\xefMaxMind.com")  # marker only, no separator/metadata


if __name__ == "__main__":
    unittest.main()
