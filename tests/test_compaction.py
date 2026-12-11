"""Concurrency + resource tests for online compaction.

Compaction must never block readers/writers for the duration of a slow
export and must keep memory bounded when the retained version holds a very
sparse /128 tree.
"""

import gc
import ipaddress
import threading
import time
import tracemalloc
import unittest

from policy.store import Store
from policy.trie import make_leaf, tset


class CompactionConcurrencyTest(unittest.TestCase):
    def test_reads_and_writes_progress_during_compaction(self):
        store = Store()
        for i in range(1, 6):
            store.revise("ipv4", [
                {"op": "replace", "cidr": f"10.{i}.0.0/16",
                 "record": {"i": i, "blob": "x" * 2000}}])
        version, lease = store.begin_export(1)
        errors = []
        seen = []

        def reader():
            try:
                for _ in range(50):
                    seen.append(store.lookup(5, "10.5.1.1")["record"]["i"])
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        thread = threading.Thread(target=reader)
        thread.start()
        started = time.monotonic()
        store.compact(floor_version=2)
        thread.join(10)
        elapsed = time.monotonic() - started
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(set(seen), {5})
        self.assertLess(elapsed, 5)
        store.end_export(lease)

    def test_compaction_does_not_stall_under_threaded_revisions(self):
        store = Store()
        store.revise("ipv4", [{"op": "replace", "cidr": "10.0.0.0/8",
                               "record": {"v": 0}}])
        stop = threading.Event()
        errors = []

        def writer():
            n = 0
            while not stop.is_set():
                try:
                    store.revise("ipv4", [
                        {"op": "replace", "cidr": f"11.{n % 200}.0.0/16",
                         "record": {"n": n}}])
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)
                    return
                n += 1

        thread = threading.Thread(target=writer)
        thread.start()
        try:
            for _ in range(5):
                store.compact(keep=2)
        finally:
            stop.set()
            thread.join(10)
        self.assertEqual(errors, [])
        self.assertGreater(store.latest_id(), 1)


class SparseCompactionMemoryTest(unittest.TestCase):
    def test_sparse_slash8_compaction_memory(self):
        """/8 with many scattered /128s: compaction must add < 16 MiB."""
        store = Store()
        ipv6 = store._versions[0].ipv6
        ipv6 = tset(ipv6, int(ipaddress.ip_network("2000::/8").network_address),
                    8, make_leaf({"plan": "base"}), 128)
        for i in range(500):
            net = ipaddress.ip_network(f"2001:db8:{i:x}::abcd/128")
            ipv6 = tset(ipv6, int(net.network_address), 128,
                        make_leaf({"plan": "gold", "idx": i}), 128)
        from policy.store import Version
        import time as _time
        store._versions[1] = Version(1, 0, "revision", _time.time(),
                                     "sparse", store._versions[0].ipv4, ipv6, {})
        store._latest = 1
        # add a couple more versions so there is something to compact away
        store.revise("ipv4", [{"op": "replace", "cidr": "10.0.0.0/8",
                               "record": {"v": 1}}])
        gc.collect()
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        result = store.compact(keep=1)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        growth = peak - before
        self.assertLess(growth, 16 * 1024 * 1024,
                        f"compaction memory growth {growth / 2**20:.1f} MiB")
        self.assertGreater(store._versions[2].ipv6.count, 500)
        self.assertEqual(result["floor_version"], 2)


if __name__ == "__main__":
    unittest.main()
