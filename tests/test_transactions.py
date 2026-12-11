"""Tests for the newer store capabilities: dual-stack transactions,
idempotency, conflict detection, snapshots, online compaction and crash
recovery."""

import json
import os
import tempfile
import unittest

from policy.errors import (
    BelowFloorError,
    IdempotencyConflictError,
    StoreError,
    VersionConflictError,
)
from policy.store import Store


def txn(store, ops, **kw):
    return store.transaction(kw.pop("family", None), ops, **kw)


class TransactionTest(unittest.TestCase):
    def setUp(self):
        self.store = Store()

    def test_dual_stack_batch_is_atomic(self):
        result = txn(self.store, [
            {"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
             "record": {"plan": "gold"}},
            {"family": "ipv6", "op": "replace", "cidr": "2001:db8::/32",
             "record": {"plan": "v6"}},
        ])
        self.assertTrue(result.created)
        version = result.version
        self.assertEqual(version.meta()["ipv4_networks"], 1)
        self.assertEqual(version.meta()["ipv6_networks"], 1)
        self.assertEqual(self.store.lookup(version.vid, "10.1.2.3")["record"],
                         {"plan": "gold"})
        self.assertEqual(self.store.lookup(version.vid, "2001:db8::1")["record"],
                         {"plan": "v6"})

    def test_family_default_and_mixed(self):
        result = txn(self.store, [
            {"op": "replace", "cidr": "10.0.0.0/8", "record": {"a": 1}},
            {"family": "ipv6", "op": "replace", "cidr": "2001:db8::/32",
             "record": {"b": 2}},
        ], family="ipv4")
        self.assertEqual(result.version.meta()["ipv4_networks"], 1)
        self.assertEqual(result.version.meta()["ipv6_networks"], 1)

    def test_illegal_input_rejects_whole_batch(self):
        before = self.store.latest_id()
        bad_batches = [
            [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
              "record": {"ok": 1}},
             {"family": "ipv6", "op": "replace", "cidr": "10.0.0.0/8",
              "record": {"bad": 1}}],
            [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
              "record": {"x": -1}}],
            [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.1/8",
              "record": {"x": 1}}],
        ]
        for ops in bad_batches:
            with self.subTest(ops=ops):
                with self.assertRaises(ValueError):
                    txn(self.store, ops)
                self.assertEqual(self.store.latest_id(), before)

    def test_idempotent_retry_returns_original(self):
        ops = [{"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
                "record": {"plan": "gold"}}]
        first = txn(self.store, ops, idempotency_key="k1", description="d")
        second = txn(self.store, ops, idempotency_key="k1", description="d")
        self.assertTrue(first.created)
        self.assertFalse(second.created)
        self.assertEqual(first.version.vid, second.version.vid)
        self.assertEqual(self.store.latest_id(), first.version.vid)
        self.assertEqual(first.payload["version"], second.payload["version"])

    def test_idempotency_key_with_different_params_conflicts(self):
        txn(self.store, [{"family": "ipv4", "op": "replace",
                         "cidr": "10.0.0.0/8", "record": {"a": 1}}],
            idempotency_key="k1")
        with self.assertRaises(IdempotencyConflictError) as ctx:
            txn(self.store, [{"family": "ipv4", "op": "replace",
                             "cidr": "10.0.0.0/8", "record": {"a": 2}}],
                idempotency_key="k1")
        self.assertEqual(ctx.exception.status, 409)
        self.assertEqual(self.store.latest_id(), 1)

    def test_stale_base_with_conflict_is_rejected(self):
        base = txn(self.store, [{"family": "ipv4", "op": "replace",
                                "cidr": "10.0.0.0/8",
                                "record": {"v": 1}}]).version
        # concurrent change inside the same /8 target
        txn(self.store, [{"family": "ipv4", "op": "replace",
                         "cidr": "10.9.0.0/16", "record": {"other": True}}])
        with self.assertRaises(VersionConflictError) as ctx:
            txn(self.store, [{"family": "ipv4", "op": "replace",
                             "cidr": "10.0.0.0/8", "record": {"v": 2}}],
                base=base.vid)
        err = ctx.exception
        self.assertEqual(err.status, 409)
        self.assertEqual(err.base, base.vid)
        self.assertEqual(err.latest, 2)
        self.assertEqual(err.conflicts[0]["cidr"], "10.0.0.0/8")
        self.assertEqual(self.store.latest_id(), 2)

    def test_stale_base_without_conflict_merges_onto_latest(self):
        base = txn(self.store, [{"family": "ipv4", "op": "replace",
                                "cidr": "10.0.0.0/8",
                                "record": {"v": 1}}]).version
        # concurrent change outside every target CIDR of the retried batch
        txn(self.store, [{"family": "ipv4", "op": "replace",
                         "cidr": "192.168.0.0/16", "record": {"far": True}}])
        result = txn(self.store, [{"family": "ipv4", "op": "replace",
                                  "cidr": "10.0.0.0/8",
                                  "record": {"v": 2}}], base=base.vid)
        self.assertEqual(result.version.vid, 3)
        self.assertEqual(self.store.lookup(3, "10.1.1.1")["record"], {"v": 2})
        # the concurrent /16 change survived the merge onto latest
        self.assertEqual(self.store.lookup(3, "192.168.1.1")["record"],
                         {"far": True})

    def test_stale_base_stale_merge_uses_latest_effective_record(self):
        base = txn(self.store, [{"family": "ipv4", "op": "replace",
                                "cidr": "10.0.0.0/8",
                                "record": {"v": 1}}]).version
        # concurrent edit of a /16 *inside* the merge target: rejected
        txn(self.store, [{"family": "ipv4", "op": "replace",
                         "cidr": "10.7.0.0/16", "record": {"far": True}}])
        with self.assertRaises(VersionConflictError):
            txn(self.store, [{"family": "ipv4", "op": "merge",
                             "cidr": "10.0.0.0/8", "record": {"v": 2}}],
                base=base.vid)

    def test_stale_base_clear_counts_whole_family(self):
        base = txn(self.store, [{"family": "ipv4", "op": "replace",
                                "cidr": "10.0.0.0/8",
                                "record": {"v": 1}}]).version
        # concurrent change inside the IPv4 family
        txn(self.store, [{"family": "ipv4", "op": "replace",
                         "cidr": "172.16.0.0/12", "record": {"v4": True}}])
        # clearing the whole IPv4 family targets every IPv4 network
        with self.assertRaises(VersionConflictError):
            txn(self.store, [{"family": "ipv4", "op": "clear"}], base=base.vid)

    def test_stale_base_clear_unchanged_family_merges(self):
        base = txn(self.store, [{"family": "ipv6", "op": "replace",
                                "cidr": "2001:db8::/32",
                                "record": {"v6": True}}]).version
        # concurrent change only in IPv4; clearing IPv6 is unaffected
        txn(self.store, [{"family": "ipv4", "op": "replace",
                         "cidr": "10.0.0.0/8", "record": {"v": 1}}])
        result = txn(self.store, [{"family": "ipv6", "op": "clear"}],
                     base=base.vid)
        self.assertEqual(result.version.meta()["ipv4_networks"], 1)
        self.assertEqual(result.version.meta()["ipv6_networks"], 0)

    def test_merge_op_folds_siblings(self):
        result = txn(self.store, [
            {"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/16",
             "record": {"plan": "x"}},
            {"family": "ipv4", "op": "replace", "cidr": "10.1.0.0/16",
             "record": {"plan": "x"}},
        ])
        self.assertEqual(result.version.meta()["ipv4_networks"], 1)
        self.assertEqual(self.store.lookup(result.version.vid, "10.1.2.3")["segment"],
                         "10.0.0.0/15")

    def test_idempotent_retry_survives_compaction_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            ops = [{"family": "ipv4", "op": "replace",
                    "cidr": "10.0.0.0/8", "record": {"plan": "gold"}}]
            first = txn(store, ops, idempotency_key="retry-1")
            vid = first.version.vid
            # derive more versions, compact past the original, recover
            txn(store, [{"family": "ipv4", "op": "replace",
                         "cidr": "11.0.0.0/8", "record": {"plan": "s"}}])
            txn(store, [{"family": "ipv4", "op": "replace",
                         "cidr": "12.0.0.0/8", "record": {"plan": "b"}}])
            store.compact(keep=1)
            store.recover()
            again = txn(store, ops, idempotency_key="retry-1")
            self.assertFalse(again.created)
            self.assertEqual(again.version.vid, vid)
            self.assertEqual(again.payload["version"]["ipv4_networks"], 1)
            store.close()

            reopened = Store(tmp)
            replay = txn(reopened, ops, idempotency_key="retry-1")
            self.assertFalse(replay.created)
            self.assertEqual(replay.version.vid, vid)
            with self.assertRaises(IdempotencyConflictError):
                txn(reopened, [{"family": "ipv4", "op": "replace",
                                "cidr": "10.0.0.0/8", "record": {"x": 1}}],
                    idempotency_key="retry-1")
            reopened.close()


class SnapshotTest(unittest.TestCase):
    def test_locked_snapshot_readable_below_floor(self):
        store = Store()
        for i in range(1, 5):
            store.revise("ipv4", [{"op": "replace", "cidr": f"10.{i}.0.0/16",
                                   "record": {"i": i}}])
        locked = store.lock_version(1)
        token = locked["snapshot"]
        store.compact(floor_version=3)
        self.assertEqual(store.floor_id(), 3)
        # new reads below the floor are rejected...
        with self.assertRaises(BelowFloorError):
            store.lookup(1, "10.1.2.3")
        with self.assertRaises(BelowFloorError):
            store.get(2)
        # ...but the locked snapshot still reads the original version
        got = store.lookup(1, "10.1.2.3", token=token)
        self.assertEqual(got["record"], {"i": 1})
        self.assertEqual(store.get(1, token=token).vid, 1)
        # unlock releases the version
        result = store.unlock(token)
        self.assertEqual(result["version"], 1)
        with self.assertRaises(BelowFloorError):
            store.get(1)
        with self.assertRaises(BelowFloorError):
            store.lookup(1, "10.1.2.3", token=token)

    def test_versions_and_latest_survive_compaction(self):
        store = Store()
        for i in range(1, 6):
            store.revise("ipv4", [{"op": "replace", "cidr": f"10.{i}.0.0/16",
                                   "record": {"i": i}}])
        store.compact(keep=2)
        ids = [v["version"] for v in store.list_versions()]
        self.assertEqual(ids, [4, 5])
        self.assertEqual(store.latest_id(), 5)
        self.assertEqual(store.lookup(5, "10.5.1.1")["record"], {"i": 5})
        # a new transaction still works and is based on latest
        result = txn(store, [{"family": "ipv4", "op": "replace",
                              "cidr": "11.0.0.0/8", "record": {"new": True}}])
        self.assertEqual(result.version.vid, 6)
        self.assertEqual(store.lookup(6, "10.5.1.1")["record"], {"i": 5})

    def test_export_lease_keeps_version_readable(self):
        store = Store()
        revise = store.revise
        revise("ipv4", [{"op": "replace", "cidr": "10.0.0.0/8",
                         "record": {"v": 1}}])
        version, lease = store.begin_export(1)
        store.compact(floor_version=1)
        self.assertEqual(store.get(1).vid, 1)  # floor == 1 is still readable
        self.assertIn(lease, store._snapshots)
        store.end_export(lease)
        # floor advanced past a leased version: retire, then purge on release
        store.revise("ipv4", [{"op": "replace", "cidr": "11.0.0.0/8",
                               "record": {"v": 2}}])
        version, lease = store.begin_export(1)
        token = [t for t, v in store._snapshots.items() if v == 1][0]
        store.compact(floor_version=2)
        self.assertEqual(store.get(1, token=token).vid, 1)
        store.end_export(lease)
        with self.assertRaises(BelowFloorError):
            store.get(1)
        with self.assertRaises(BelowFloorError):
            store.get(1, token=token)


class CompactionTest(unittest.TestCase):
    def test_floor_never_moves_backwards(self):
        store = Store()
        for i in range(1, 4):
            store.revise("ipv4", [{"op": "replace", "cidr": f"10.{i}.0.0/16",
                                   "record": {"i": i}}])
        store.compact(floor_version=3)
        with self.assertRaises(StoreError):
            store.compact(floor_version=2)
        self.assertEqual(store.floor_id(), 3)
        with self.assertRaises(StoreError):
            store.compact(floor_version=9)

    def test_below_floor_transaction_rejected(self):
        store = Store()
        for i in range(1, 4):
            store.revise("ipv4", [{"op": "replace", "cidr": f"10.{i}.0.0/16",
                                   "record": {"i": i}}])
        store.compact(floor_version=3)
        with self.assertRaises(BelowFloorError):
            txn(store, [{"family": "ipv4", "op": "replace",
                         "cidr": "12.0.0.0/8", "record": {"x": 1}}], base=1)

    def test_slow_export_does_not_block_and_finishes_on_old_version(self):
        import threading
        import time

        store = Store()
        for i in range(1, 6):
            store.revise("ipv4", [
                {"op": "replace", "cidr": f"10.{i}.0.0/16",
                 "record": {"i": i, "blob": "x" * 100}}])
        version, lease = store.begin_export(1)
        result = {}

        def reader():
            time.sleep(0.05)
            result["lookup"] = store.lookup(5, "10.5.1.1")
            result["txn"] = txn(store, [{"family": "ipv4", "op": "replace",
                                        "cidr": "13.0.0.0/8",
                                        "record": {"new": 1}}]).version.vid

        thread = threading.Thread(target=reader)
        thread.start()
        store.compact(floor_version=2)
        # the pinned export still sees the original tree
        self.assertEqual(store.get(1, token=[t for t, v in store._snapshots.items()
                                            if v == 1][0]).vid, 1)
        thread.join(5)
        self.assertEqual(result["lookup"]["record"]["i"], 5)
        self.assertGreaterEqual(result["txn"], 6)
        store.end_export(lease)


    def test_unlock_purges_import_payload_of_retired_version(self):
        from policy.samples import build_samples
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            store.import_mmdb(build_samples()["valid-v4-28bit"]["data"])
            payload = os.path.join(tmp, "imports", "v1.mmdb")
            self.assertTrue(os.path.exists(payload))
            store.revise("ipv4", [{"op": "replace", "cidr": "11.0.0.0/8",
                                   "record": {"v": 2}}])
            locked = store.lock_version(1)
            store.compact(floor_version=2)
            # still referenced by the snapshot: payload and version stay
            self.assertTrue(os.path.exists(payload))
            self.assertEqual(store.get(1, token=locked["snapshot"]).vid, 1)
            result = store.unlock(locked["snapshot"])
            self.assertIn("imports/v1.mmdb", result["removed_files"])
            self.assertFalse(os.path.exists(payload))
            with self.assertRaises(BelowFloorError):
                store.get(1)
            store.close()

    def test_unlock_unknown_snapshot_404(self):
        from policy.errors import NotFoundError
        store = Store()
        with self.assertRaises(NotFoundError):
            store.unlock("nope")


class PersistenceTest(unittest.TestCase):
    def test_journal_tail_truncation_is_detected_and_truncated(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            store.revise("ipv4", [{"op": "replace", "cidr": "10.0.0.0/8",
                                   "record": {"v": 1}}])
            store.close()
            journal = os.path.join(tmp, "journal.jsonl")
            size = os.path.getsize(journal)
            # simulate a power cut in the middle of writing the next record
            with open(journal, "ab") as fh:
                fh.write(b'{"kind":"revise","vid":2,"base":1,"family":"ipv4"')
            reopened = Store(tmp)
            recovery = reopened.last_recovery
            self.assertEqual(recovery["truncated_at"], size)
            self.assertEqual(os.path.getsize(journal), size)
            self.assertEqual(reopened.latest_id(), 1)
            self.assertEqual(reopened.lookup(1, "10.1.1.1")["record"], {"v": 1})
            # repeated recovery is stable
            before = os.path.getsize(journal)
            again = reopened.recover()
            self.assertIsNone(again["truncated_at"])
            self.assertEqual(os.path.getsize(journal), before)
            reopened.close()
            third = Store(tmp)
            self.assertEqual(third.latest_id(), 1)
            third.close()

    def test_orphan_import_and_temp_files_are_cleaned(self):
        samples = __import__("policy.samples", fromlist=["build_samples"]).build_samples()
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            store.import_mmdb(samples["valid-v4-28bit"]["data"])
            store.close()
            imports = os.path.join(tmp, "imports")
            with open(os.path.join(imports, "v999.mmdb"), "wb") as fh:
                fh.write(b"garbage")
            with open(os.path.join(imports, "v1.mmdb.tmp"), "wb") as fh:
                fh.write(b"partial")
            with open(os.path.join(tmp, "checkpoint.jsonl.tmp"), "wb") as fh:
                fh.write(b"partial")
            reopened = Store(tmp)
            self.assertFalse(os.path.exists(os.path.join(imports, "v999.mmdb")))
            self.assertFalse(os.path.exists(os.path.join(imports, "v1.mmdb.tmp")))
            self.assertFalse(os.path.exists(os.path.join(tmp,
                                                         "checkpoint.jsonl.tmp")))
            self.assertTrue(os.path.exists(os.path.join(imports, "v1.mmdb")))
            self.assertEqual(reopened.latest_id(), 1)
            self.assertTrue(reopened.last_recovery["removed"])
            reopened.close()

    def test_compaction_checkpoint_survives_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            for i in range(1, 5):
                store.revise("ipv4", [
                    {"op": "replace", "cidr": f"10.{i}.0.0/16",
                     "record": {"i": i}}])
            store.compact(floor_version=3)
            expected = store.lookup(4, "10.4.1.1")
            store.close()
            reopened = Store(tmp)
            self.assertEqual(reopened.floor_id(), 3)
            self.assertEqual(reopened.latest_id(), 4)
            self.assertEqual([v["version"] for v in reopened.list_versions()],
                             [3, 4])
            self.assertEqual(reopened.lookup(4, "10.4.1.1"), expected)
            with self.assertRaises(BelowFloorError):
                reopened.lookup(1, "10.1.1.1")
            reopened.close()

    def test_half_written_checkpoint_is_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            for i in range(1, 4):
                store.revise("ipv4", [
                    {"op": "replace", "cidr": f"10.{i}.0.0/16",
                     "record": {"i": i}}])
            store.close()
            cp = os.path.join(tmp, "checkpoint.jsonl")
            with open(cp, "wb") as fh:
                fh.write(b'{"kind":"checkpoint","floor":1,"latest":3')
            reopened = Store(tmp)
            # the corrupt checkpoint is ignored; the journal rebuilds all
            self.assertEqual(reopened.latest_id(), 3)
            self.assertEqual(reopened.floor_id(), 0)
            self.assertEqual(reopened.lookup(3, "10.3.1.1")["record"], {"i": 3})
            reopened.close()


if __name__ == "__main__":
    unittest.main()
