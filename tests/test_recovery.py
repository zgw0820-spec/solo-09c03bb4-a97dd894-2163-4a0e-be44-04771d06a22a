"""Recovery tests driven by the shipped abnormal-artifact samples.

Each fixture reproduces one on-disk failure mode and is replayed against a
real data directory:

* a journal tail cut mid-record (power loss during append);
* an import payload written but never committed (orphan package);
* compaction leftovers (checkpoint temp file, journal rewrite not renamed).

In every case the store must come up, keep every confirmed transaction,
report the truncation offset plus floor/latest, and be stable across
repeated recovery/restart cycles.
"""

import json
import os
import tempfile
import unittest

from policy.samples import build_samples
from policy.store import Store


def write_journal(dirpath, entries):
    path = os.path.join(dirpath, "journal.jsonl")
    with open(path, "wb") as fh:
        for entry in entries:
            fh.write(json.dumps(entry, sort_keys=True).encode("utf-8") + b"\n")
    return path


class RecoverySampleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.samples = build_samples()

    def confirmed_store(self, dirpath):
        store = Store(dirpath)
        store.revise("ipv4", [
            {"op": "replace", "cidr": "192.168.0.0/16", "record": {"keep": 1}}])
        return store

    def test_journal_tail_halfwrite(self):
        fixture = self.samples["recovery-journal-tail-halfwrite"]
        with tempfile.TemporaryDirectory() as tmp:
            store = self.confirmed_store(tmp)
            store.close()
            journal = os.path.join(tmp, "journal.jsonl")
            # append the fixture: one complete record then a half-written one
            with open(journal, "ab") as fh:
                fh.write(fixture["data"])
            offset = os.path.getsize(journal) - len(fixture["data"]) \
                + fixture["truncate_offset"]

            reopened = Store(tmp)
            recovery = reopened.last_recovery
            self.assertEqual(recovery["truncated_at"], offset)
            self.assertEqual(recovery["floor_version"], 0)
            # the complete fixture record (vid 3) replayed on top of v1
            self.assertEqual(recovery["latest_version"], 3)
            # the confirmed version (the original one) is intact
            self.assertEqual(reopened.lookup(1, "192.168.1.1")["record"],
                             {"keep": 1})
            self.assertEqual(reopened.lookup(3, "10.5.5.5")["record"],
                             {"plan": "gold"})
            # the fixture transaction was based on v1, so its state carries over
            self.assertEqual(reopened.lookup(3, "192.168.1.1")["record"],
                             {"keep": 1})
            self.assertEqual(os.path.getsize(journal), offset)

            # repeated recovery and a second restart are identical
            first = reopened.recover()
            self.assertIsNone(first["truncated_at"])
            before = [v["version"] for v in reopened.list_versions()]
            reopened.close()
            again = Store(tmp)
            self.assertEqual([v["version"] for v in again.list_versions()], before)
            self.assertEqual(again.last_recovery["truncated_at"], None)
            again.close()

    def test_uncommitted_import_package(self):
        fixture = self.samples["recovery-uncommitted-import"]
        with tempfile.TemporaryDirectory() as tmp:
            store = self.confirmed_store(tmp)
            store.close()
            imports = os.path.join(tmp, "imports")
            orphan = os.path.join(imports, "v2.mmdb")
            with open(orphan, "wb") as fh:
                fh.write(fixture["data"])
            self.assertTrue(os.path.exists(orphan))

            reopened = Store(tmp)
            self.assertFalse(os.path.exists(orphan))
            self.assertIn("imports/v2.mmdb", reopened.last_recovery["removed"])
            self.assertEqual(reopened.latest_id(), 1)
            self.assertEqual(reopened.lookup(1, "192.168.1.1")["record"],
                             {"keep": 1})
            # a second recovery is a no-op
            self.assertEqual(reopened.recover()["removed"], [])
            reopened.close()

    def test_compaction_leftovers(self):
        fixture = self.samples["recovery-compaction-leftover"]
        bundle = json.loads(fixture["data"])
        with tempfile.TemporaryDirectory() as tmp:
            store = self.confirmed_store(tmp)
            store.close()
            with open(os.path.join(tmp, "checkpoint.jsonl.tmp"), "wb") as fh:
                fh.write(bundle["checkpoint_tmp"].encode("utf-8"))
            with open(os.path.join(tmp, "journal.jsonl.new"), "wb") as fh:
                fh.write(bundle["journal_new"].encode("utf-8"))

            reopened = Store(tmp)
            removed = reopened.last_recovery["removed"]
            self.assertIn("checkpoint.jsonl.tmp", removed)
            self.assertIn("journal.jsonl.new", removed)
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "checkpoint.jsonl.tmp")))
            self.assertFalse(os.path.exists(
                os.path.join(tmp, "journal.jsonl.new")))
            # the live journal is untouched by the leftover rewrite
            self.assertEqual(reopened.latest_id(), 1)
            self.assertEqual(reopened.lookup(1, "192.168.1.1")["record"],
                             {"keep": 1})
            reopened.close()

    def test_all_failure_modes_at_once_are_idempotent(self):
        tail = self.samples["recovery-journal-tail-halfwrite"]
        orphan = self.samples["recovery-uncommitted-import"]
        left = json.loads(self.samples["recovery-compaction-leftover"]["data"])
        with tempfile.TemporaryDirectory() as tmp:
            store = self.confirmed_store(tmp)
            store.revise("ipv6", [
                {"op": "replace", "cidr": "2001:db8::/32",
                 "record": {"v6": True}}])
            confirmed = [v["version"] for v in store.list_versions()]
            store.close()

            with open(os.path.join(tmp, "journal.jsonl"), "ab") as fh:
                fh.write(tail["data"])
            with open(os.path.join(tmp, "imports", "v9.mmdb"), "wb") as fh:
                fh.write(orphan["data"])
            with open(os.path.join(tmp, "checkpoint.jsonl.tmp"), "wb") as fh:
                fh.write(left["checkpoint_tmp"].encode())
            with open(os.path.join(tmp, "journal.jsonl.new"), "wb") as fh:
                fh.write(left["journal_new"].encode())

            first = Store(tmp)
            report = first.last_recovery
            self.assertIsNotNone(report["truncated_at"])
            self.assertEqual(report["floor_version"], 0)
            self.assertEqual(report["latest_version"], 3)  # 2 confirmed + 1 tail
            self.assertEqual(report["latest_version"],
                             first.latest_id())
            # every confirmed version survived
            for vid in confirmed:
                self.assertIsNotNone(first.get(vid))
            self.assertEqual(first.lookup(2, "2001:db8::1")["record"],
                             {"v6": True})
            first_stable = first.recover()
            self.assertFalse(first_stable["removed"])
            self.assertIsNone(first_stable["truncated_at"])
            ids = [v["version"] for v in first.list_versions()]
            first.close()

            second = Store(tmp)
            self.assertEqual([v["version"] for v in second.list_versions()], ids)
            self.assertIsNone(second.last_recovery["truncated_at"])
            self.assertEqual(second.lookup(2, "2001:db8::1")["record"],
                             {"v6": True})
            second.close()


if __name__ == "__main__":
    unittest.main()
