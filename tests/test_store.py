"""Store tests: versioned revisions, batch rejection, import, journal replay."""

import tempfile
import unittest

from policy.samples import build_samples
from policy.store import BatchError, Store


def revise(store, family="ipv4", ops=(), **kw):
    return store.revise(family, list(ops), **kw)


class RevisionTest(unittest.TestCase):
    def setUp(self):
        self.store = Store()

    def test_replace_and_lookup(self):
        v = revise(self.store, ops=[
            {"op": "replace", "cidr": "10.0.0.0/8", "record": {"plan": "gold"}},
        ])
        self.assertEqual(v.vid, 1)
        got = self.store.lookup(1, "10.1.2.3")
        self.assertEqual(got["segment"], "10.0.0.0/8")
        self.assertEqual(got["record"], {"plan": "gold"})
        self.assertIsNone(self.store.lookup(1, "11.0.0.1")["record"])

    def test_merge_keys(self):
        revise(self.store, ops=[
            {"op": "replace", "cidr": "10.0.0.0/8",
             "record": {"plan": "gold", "tags": {"a": "1"}}},
        ])
        v = revise(self.store, ops=[
            {"op": "merge", "cidr": "10.1.0.0/16",
             "record": {"score": 90, "tags": {"b": "2"}}},
        ])
        got = self.store.lookup(v.vid, "10.1.2.3")
        self.assertEqual(got["record"], {
            "plan": "gold", "score": 90, "tags": {"a": "1", "b": "2"}})
        # complement keeps the original record
        got = self.store.lookup(v.vid, "10.2.2.3")
        self.assertEqual(got["record"], {"plan": "gold", "tags": {"a": "1"}})

    def test_clear_cidr_and_clear_family(self):
        revise(self.store, ops=[
            {"op": "replace", "cidr": "10.0.0.0/8", "record": {"a": 1}},
            {"op": "replace", "cidr": "192.168.0.0/16", "record": {"b": 2}},
        ])
        v = revise(self.store, ops=[{"op": "clear", "cidr": "10.0.0.0/8"}])
        self.assertIsNone(self.store.lookup(v.vid, "10.1.2.3")["record"])
        self.assertEqual(self.store.lookup(v.vid, "192.168.3.3")["record"], {"b": 2})
        v = revise(self.store, ops=[{"op": "clear"}])
        self.assertEqual(v.meta()["ipv4_networks"], 0)
        self.assertIsNone(self.store.lookup(v.vid, "192.168.3.3")["record"])

    def test_sibling_merge_visible_in_lookup_segment(self):
        v = revise(self.store, ops=[
            {"op": "replace", "cidr": "10.0.0.0/16", "record": {"a": 1}},
            {"op": "replace", "cidr": "10.1.0.0/16", "record": {"a": 1}},
        ])
        got = self.store.lookup(v.vid, "10.1.200.3")
        self.assertEqual(got["segment"], "10.0.0.0/15")
        self.assertEqual(got["record"], {"a": 1})

    def test_old_versions_immutable(self):
        revise(self.store, ops=[
            {"op": "replace", "cidr": "10.0.0.0/8", "record": {"v": 1}}])
        revise(self.store, ops=[
            {"op": "replace", "cidr": "10.0.0.0/8", "record": {"v": 2}}])
        self.assertEqual(self.store.lookup(1, "10.0.0.1")["record"], {"v": 1})
        self.assertEqual(self.store.lookup(2, "10.0.0.1")["record"], {"v": 2})

    def test_base_version(self):
        revise(self.store, ops=[
            {"op": "replace", "cidr": "10.0.0.0/8", "record": {"v": 1}}])
        revise(self.store, ops=[
            {"op": "replace", "cidr": "11.0.0.0/8", "record": {"v": 2}}])
        v = revise(self.store, base=1, ops=[
            {"op": "replace", "cidr": "12.0.0.0/8", "record": {"v": 3}}])
        self.assertIsNone(self.store.lookup(v.vid, "11.0.0.1")["record"])
        self.assertEqual(self.store.lookup(v.vid, "12.0.0.1")["record"], {"v": 3})

    def test_illegal_cidr_rejects_whole_batch(self):
        before = self.store.latest_id()
        for bad in ("10.0.0.1/8", "10.0.0.0/33", "not-a-cidr", "10.0.0.0/8x"):
            with self.subTest(cidr=bad):
                with self.assertRaises(BatchError):
                    revise(self.store, ops=[
                        {"op": "replace", "cidr": "192.168.0.0/24",
                         "record": {"ok": 1}},
                        {"op": "replace", "cidr": bad, "record": {"ok": 1}},
                    ])
                self.assertEqual(self.store.latest_id(), before)
        # nothing from any rejected batch was applied
        self.assertIsNone(self.store.lookup(before, "192.168.0.1")["record"])

    def test_family_mismatch_rejects_batch(self):
        with self.assertRaises(BatchError):
            revise(self.store, family="ipv4", ops=[
                {"op": "replace", "cidr": "2001:db8::/32", "record": {"a": 1}}])
        with self.assertRaises(BatchError):
            revise(self.store, family="ipv6", ops=[
                {"op": "replace", "cidr": "10.0.0.0/8", "record": {"a": 1}}])
        self.assertEqual(self.store.latest_id(), 0)

    def test_mapped_range_reserved(self):
        with self.assertRaises(BatchError):
            revise(self.store, family="ipv6", ops=[
                {"op": "replace", "cidr": "::ffff:10.0.0.0/104", "record": {"a": 1}}])

    def test_invalid_record_rejected(self):
        for bad_record in ({"a": -1}, {"a": 1.5}, {"a": [1]}, {"a": None},
                           {"a": "x" * 0 and 1 or 1.0}):
            with self.subTest(record=bad_record):
                with self.assertRaises(BatchError):
                    revise(self.store, ops=[
                        {"op": "replace", "cidr": "10.0.0.0/8",
                         "record": bad_record}])
        self.assertEqual(self.store.latest_id(), 0)

    def test_unknown_op_rejected(self):
        with self.assertRaises(BatchError):
            revise(self.store, ops=[{"op": "delete", "cidr": "10.0.0.0/8"}])

    def test_ipv6_revision(self):
        v = revise(self.store, family="ipv6", ops=[
            {"op": "replace", "cidr": "2001:db8::/32", "record": {"net": "v6"}}])
        got = self.store.lookup(v.vid, "2001:db8::dead")
        self.assertEqual(got["segment"], "2001:db8::/32")
        self.assertEqual(got["record"], {"net": "v6"})


class ImportTest(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.samples = build_samples()

    def test_import_valid_sample(self):
        version, summary = self.store.import_mmdb(
            self.samples["valid-v4-28bit"]["data"], description="sample")
        self.assertEqual(summary["record_size"], 28)
        self.assertEqual(summary["entries"], 11)
        self.assertGreater(summary["pointers_resolved"], 0)
        got = self.store.lookup(version.vid, "10.1.2.3")
        self.assertEqual(got["record"]["country"], "CN")
        self.assertEqual(got["record"]["score"], 91)  # 10.1.0.0/16 record B

    def test_import_v6_mapped_split(self):
        version, _ = self.store.import_mmdb(self.samples["valid-v6-28bit"]["data"])
        meta = version.meta()
        self.assertEqual(meta["ipv4_networks"], 1)   # ::ffff:10.0.0.0/104 -> 10.0.0.0/8
        self.assertEqual(meta["ipv6_networks"], 17)
        got = self.store.lookup(version.vid, "10.3.3.3")
        self.assertEqual(got["segment"], "10.0.0.0/8")
        self.assertEqual(got["record"]["score"], 60)

    def test_failed_import_keeps_old_versions(self):
        good = self.samples["valid-v4-28bit"]["data"]
        self.store.import_mmdb(good)
        before = self.store.list_versions()
        for name, info in self.samples.items():
            if info["expect"] != "error":
                continue
            with self.subTest(sample=name):
                from mmdb.errors import MMDBError
                with self.assertRaises(MMDBError):
                    self.store.import_mmdb(info["data"])
        self.assertEqual(self.store.list_versions(), before)
        self.assertEqual(self.store.lookup(1, "10.1.2.3")["record"]["score"], 91)


class JournalTest(unittest.TestCase):
    def test_replay_restores_versions(self):
        samples = build_samples()
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            store.revise("ipv4", [
                {"op": "replace", "cidr": "10.0.0.0/8", "record": {"plan": "gold"}}],
                description="first")
            store.import_mmdb(samples["valid-v6-28bit"]["data"],
                              description="v6 sample")
            store.revise("ipv6", [
                {"op": "merge", "cidr": "2001:db8:dead::/48",
                 "record": {"extra": "yes"}}])
            expected = [v["version"] for v in store.list_versions()]
            probe_v4 = store.lookup(1, "10.9.9.9")
            probe_v6 = store.lookup(3, "2001:db8:dead::1")
            store.close()

            reopened = Store(tmp)
            self.assertEqual([v["version"] for v in reopened.list_versions()],
                             expected)
            self.assertEqual(reopened.lookup(1, "10.9.9.9"), probe_v4)
            self.assertEqual(reopened.lookup(3, "2001:db8:dead::1"), probe_v6)
            reopened.close()


if __name__ == "__main__":
    unittest.main()
