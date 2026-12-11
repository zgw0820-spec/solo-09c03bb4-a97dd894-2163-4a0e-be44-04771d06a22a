"""Writer tests: round-trip consistency, minimal record width, pointer
reuse, streaming memory bound, determinism."""

import gc
import ipaddress
import tracemalloc
import unittest

from mmdb.encoder import canon_key, encode_pointer
from mmdb.reader import load
from mmdb.writer import choose_record_size, export_mmdb
from policy.trie import EMPTY, combined_view, make_leaf, tentries, tset


def build_trie(networks, depth=32):
    root = EMPTY
    for cidr, record in networks:
        net = ipaddress.ip_network(cidr)
        root = tset(root, int(net.network_address), net.prefixlen,
                    make_leaf(record), depth)
    return root


def export_bytes(root, depth, ip_version, **kw):
    args = dict(max_depth=depth, ip_version=ip_version, database_type="TestDB",
                description="test", build_epoch=1_700_000_000)
    args.update(kw)
    return b"".join(export_mmdb(root, **args))


def canonical_entries(root, depth):
    return sorted((prefix, plen, canon_key(rec))
                  for prefix, plen, rec in tentries(root, depth))


class RecordSizeChoiceTest(unittest.TestCase):
    def test_minimal_width_boundaries(self):
        self.assertEqual(choose_record_size(0), 24)
        self.assertEqual(choose_record_size((1 << 24) - 1), 24)
        self.assertEqual(choose_record_size(1 << 24), 28)
        self.assertEqual(choose_record_size((1 << 28) - 1), 28)
        self.assertEqual(choose_record_size(1 << 28), 32)
        self.assertEqual(choose_record_size((1 << 32) - 1), 32)

    def test_too_large(self):
        with self.assertRaises(ValueError):
            choose_record_size(1 << 32)


class PointerEncodingTest(unittest.TestCase):
    def test_boundaries(self):
        self.assertEqual(encode_pointer(0), b"\x40\x00")
        self.assertEqual(encode_pointer(2047), b"\x47\xff")
        self.assertEqual(encode_pointer(2048), b"\x48\x00\x00")
        self.assertEqual(encode_pointer(526335), b"\x4f\xff\xff")
        self.assertEqual(encode_pointer(526336), b"\x50\x00\x00\x00")
        self.assertEqual(encode_pointer(526336 + (1 << 27) - 1), b"\x57\xff\xff\xff")
        self.assertEqual(encode_pointer(526336 + (1 << 27)),
                         b"\x58" + (526336 + (1 << 27)).to_bytes(4, "big"))
        with self.assertRaises(ValueError):
            encode_pointer(1 << 32)


SHARED_MAP = {"env": "prod", "region": "cn-north", "segment": "gold"}
RECORDS = {
    "A": {"country": "CN", "score": 85, "active": True, "tags": SHARED_MAP},
    "B": {"country": "CN", "score": 91, "active": False, "tags": SHARED_MAP},
    "C": {"country": "US", "score": 0, "active": True,
          "tags": {"env": "dev", "region": "us-west", "segment": "bronze"},
          "big": (1 << 100) + 7, "u64": (1 << 64) - 1, "u32": 1 << 32,
          "u16": 65535, "byte": 255, "zero": 0},
}


class RoundTripTest(unittest.TestCase):
    def _mixed_tries(self):
        v4 = build_trie([
            ("10.0.0.0/8", RECORDS["A"]),
            ("10.1.0.0/16", RECORDS["B"]),
            ("192.168.0.0/24", RECORDS["A"]),
            ("203.0.113.0/24", RECORDS["C"]),
        ])
        v6 = build_trie([
            ("2001:db8::/32", RECORDS["A"]),
            ("2001:db8:dead::/48", RECORDS["B"]),
        ], depth=128)
        return v4, v6

    def test_round_trip_ipv4_only(self):
        v4, _ = self._mixed_tries()
        root, depth, ip_version = combined_view(v4, EMPTY)
        self.assertEqual(ip_version, 4)
        blob = export_bytes(root, depth, ip_version)
        parsed = load(blob)
        self.assertEqual(parsed.metadata.record_size, 24)  # minimal width
        got = sorted((p, l, canon_key(r)) for p, l, r in parsed.entries)
        self.assertEqual(got, canonical_entries(v4, 32))
        self.assertGreater(parsed.pointer_count, 0)  # reuse happened

    def test_round_trip_combined_v6(self):
        v4, v6 = self._mixed_tries()
        root, depth, ip_version = combined_view(v4, v6)
        self.assertEqual(ip_version, 6)
        blob = export_bytes(root, depth, ip_version)
        parsed = load(blob)
        got = sorted((p, l, canon_key(r)) for p, l, r in parsed.entries)
        self.assertEqual(got, canonical_entries(root, 128))
        # IPv4 networks appear under the mapped prefix
        mapped_prefixes = [p for p, l, _ in parsed.entries if l >= 96
                           and (p >> 32) == 0xFFFF]
        self.assertTrue(mapped_prefixes)

    def test_pointer_reuse_shrinks_output(self):
        # many copies of the same large record -> data section stays tiny
        record = {"long": "x" * 200, "nested": SHARED_MAP}
        nets = [(f"10.{i}.0.0/16", record) for i in range(50)]
        v4 = build_trie(nets)
        root, depth, ip_version = combined_view(v4, EMPTY)
        blob = export_bytes(root, depth, ip_version)
        parsed = load(blob)
        # one copy of the record, all tree leaves point at it
        self.assertLess(parsed.data_size, 400)
        # same-valued sibling /16s merge canonically; export matches the trie
        got = sorted((p, l, canon_key(r)) for p, l, r in parsed.entries)
        self.assertEqual(got, canonical_entries(v4, 32))
        self.assertLess(len(parsed.entries), 50)
        for _, _, rec in parsed.entries:
            self.assertEqual(rec, record)

    def test_repeated_strings_and_maps_use_pointers(self):
        v4, _ = self._mixed_tries()
        root, depth, ip_version = combined_view(v4, EMPTY)
        blob = export_bytes(root, depth, ip_version)
        # the shared 16-char string "cn-north" appears in several records but
        # is stored once: the file must be much smaller than naive repetition
        naive = len(blob)
        self.assertLess(naive, 4 * 200)
        parsed = load(blob)
        self.assertGreaterEqual(parsed.pointer_count, 5)

    def test_uint_boundaries_round_trip(self):
        rec = RECORDS["C"]
        v4 = build_trie([("203.0.113.0/24", rec)])
        root, depth, ip_version = combined_view(v4, EMPTY)
        parsed = load(export_bytes(root, depth, ip_version))
        got = parsed.entries[0][2]
        self.assertEqual(got, rec)

    def test_record_size_override(self):
        v4 = build_trie([("10.0.0.0/8", RECORDS["A"])])
        root, depth, ip_version = combined_view(v4, EMPTY)
        for size in (24, 28, 32):
            blob = export_bytes(root, depth, ip_version, record_size_override=size)
            self.assertEqual(load(blob).metadata.record_size, size)

    def test_deterministic(self):
        v4, v6 = self._mixed_tries()
        root, depth, ip_version = combined_view(v4, v6)
        self.assertEqual(export_bytes(root, depth, ip_version),
                         export_bytes(root, depth, ip_version))

    def test_empty_database(self):
        root, depth, ip_version = combined_view(EMPTY, EMPTY)
        blob = export_bytes(root, depth, ip_version)
        parsed = load(blob)
        self.assertEqual(parsed.entries, [])
        self.assertEqual(parsed.metadata.node_count, 1)


class SparseExportMemoryTest(unittest.TestCase):
    def test_sparse_slashes_in_slash8_export_memory(self):
        """Scattered /128s inside a /8: export must stream with < 16 MiB
        of additional memory."""
        v6 = build_trie([("2000::/8", {"plan": "base", "active": True})], depth=128)
        for i in range(500):
            net = ipaddress.ip_network(f"2001:db8:{i:x}::abcd/128")
            v6 = tset(v6, int(net.network_address), 128,
                      make_leaf({"plan": "gold", "idx": i, "active": False}), 128)
        root, depth, ip_version = combined_view(EMPTY, v6)
        self.assertGreater(root.size, 10000)  # genuinely large tree

        gc.collect()
        tracemalloc.start()
        before = tracemalloc.get_traced_memory()[0]
        total = 0
        chunks = []
        for chunk in export_mmdb(root, max_depth=depth, ip_version=ip_version,
                                 database_type="T", description="sparse",
                                 build_epoch=1):
            total += len(chunk)
            chunks.append(chunk)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        growth = peak - before
        self.assertLess(growth, 16 * 1024 * 1024,
                        f"export memory growth {growth / 2**20:.1f} MiB >= 16 MiB")
        # and the streamed file is a valid, consistent database
        parsed = load(b"".join(chunks))
        got = sorted((p, l, canon_key(r)) for p, l, r in parsed.entries)
        self.assertEqual(got, canonical_entries(v6, 128))
        self.assertEqual(len(parsed.entries), v6.count)
        self.assertEqual(total, len(b"".join(chunks)))


if __name__ == "__main__":
    unittest.main()
