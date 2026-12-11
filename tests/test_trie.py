"""Canonical trie semantics: complement preservation, sibling merge, lookup."""

import ipaddress
import unittest

from policy.trie import (
    EMPTY,
    Leaf,
    combined_view,
    is_empty,
    make_leaf,
    tentries,
    tlookup,
    tlookup_value_at,
    tset,
)


def bits(cidr):
    net = ipaddress.ip_network(cidr)
    return int(net.network_address), net.prefixlen


def set_cidr(root, cidr, record, depth=32):
    prefix, plen = bits(cidr)
    return tset(root, prefix, plen, make_leaf(record), depth)


def lookup(root, ip, depth=32):
    prefix, plen, value = tlookup(root, int(ipaddress.ip_address(ip)), depth)
    segment = str(ipaddress.ip_network((prefix, plen)))
    return segment, value


class TrieTest(unittest.TestCase):
    def test_empty_lookup(self):
        segment, value = lookup(EMPTY, "10.1.2.3")
        self.assertEqual(segment, "0.0.0.0/0")
        self.assertIsNone(value)

    def test_set_and_lookup(self):
        root = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        self.assertEqual(lookup(root, "10.9.8.7"), ("10.0.0.0/8", {"a": 1}))
        # outside the /8: the canonical *empty* segment covering 11.x is the
        # collapsed sibling leaf 11.0.0.0/8
        self.assertEqual(lookup(root, "11.0.0.1"), ("11.0.0.0/8", None))

    def test_subnet_change_preserves_complement(self):
        root = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        root = set_cidr(root, "10.1.0.0/16", {"b": 2})
        # the modified subnet
        self.assertEqual(lookup(root, "10.1.9.9"), ("10.1.0.0/16", {"b": 2}))
        # complementary segments keep the original value
        self.assertEqual(lookup(root, "10.0.9.9"), ("10.0.0.0/16", {"a": 1}))
        self.assertEqual(lookup(root, "10.2.0.1"), ("10.2.0.0/15", {"a": 1}))
        self.assertEqual(lookup(root, "10.255.1.1"), ("10.128.0.0/9", {"a": 1}))

    def test_same_value_siblings_merge_into_parent(self):
        root = set_cidr(EMPTY, "10.0.0.0/16", {"a": 1})
        root = set_cidr(root, "10.1.0.0/16", {"a": 1})
        # equal-valued complementary siblings collapse to the parent /15
        self.assertEqual(lookup(root, "10.0.5.5"), ("10.0.0.0/15", {"a": 1}))
        self.assertEqual(lookup(root, "10.1.5.5"), ("10.0.0.0/15", {"a": 1}))
        self.assertEqual(root.count, 1)

    def test_both_empty_siblings_merge_into_parent(self):
        root = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        root = set_cidr(root, "10.0.0.0/16", None)
        root = set_cidr(root, "10.1.0.0/16", None)
        # both-empty complementary siblings collapse to an empty /15
        self.assertEqual(lookup(root, "10.0.5.5"), ("10.0.0.0/15", None))
        self.assertEqual(lookup(root, "10.1.5.5"), ("10.0.0.0/15", None))
        # the rest of the /8 keeps its value
        self.assertEqual(lookup(root, "10.2.5.5"), ("10.2.0.0/15", {"a": 1}))
        # seven non-empty complement leaves of the cleared /15 remain in the /8
        self.assertEqual(root.count, 7)

    def test_merge_cascade_to_root(self):
        root = set_cidr(EMPTY, "10.0.0.0/9", {"x": True})
        root = set_cidr(root, "10.128.0.0/9", {"x": True})
        # the two /9s collapse back into a single uniform /8 leaf
        self.assertEqual(root.count, 1)
        self.assertEqual(lookup(root, "10.200.1.1"), ("10.0.0.0/8", {"x": True}))
        self.assertEqual(lookup(root, "10.0.0.1"), ("10.0.0.0/8", {"x": True}))

    def test_clear_everything_collapses_to_empty(self):
        root = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        root = set_cidr(root, "10.0.0.0/8", None)
        self.assertTrue(is_empty(root))

    def test_persistence_old_root_unchanged(self):
        root1 = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        root2 = set_cidr(root1, "10.1.0.0/16", {"b": 2})
        self.assertEqual(lookup(root1, "10.1.2.3"), ("10.0.0.0/8", {"a": 1}))
        self.assertEqual(lookup(root2, "10.1.2.3"), ("10.1.0.0/16", {"b": 2}))

    def test_bool_and_int_values_stay_distinct(self):
        root = set_cidr(EMPTY, "10.0.0.0/16", {"v": 1})
        root = set_cidr(root, "10.1.0.0/16", {"v": True})
        # 1 and True are different values: no merge may happen
        self.assertEqual(lookup(root, "10.0.0.1"), ("10.0.0.0/16", {"v": 1}))
        self.assertEqual(lookup(root, "10.1.0.1"), ("10.1.0.0/16", {"v": True}))
        self.assertEqual(root.count, 2)

    def test_entries_round_trip(self):
        root = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        root = set_cidr(root, "10.1.0.0/16", {"b": 2})
        root = set_cidr(root, "192.168.0.0/24", {"a": 1})
        entries = sorted(
            (str(ipaddress.ip_network((p, l))), tuple(sorted(r.items())))
            for p, l, r in tentries(root, 32)
        )
        self.assertEqual(len(entries), root.count)
        self.assertIn(("10.1.0.0/16", (("b", 2),)), entries)
        self.assertIn(("192.168.0.0/24", (("a", 1),)), entries)

    def test_ipv6_depth(self):
        root = set_cidr(EMPTY, "2001:db8::/32", {"net": "v6"}, depth=128)
        root = set_cidr(root, "2001:db8:dead::/48", {"net": "dead"}, depth=128)
        segment, value = lookup(root, "2001:db8:dead::1", depth=128)
        self.assertEqual((segment, value), ("2001:db8:dead::/48", {"net": "dead"}))
        segment, value = lookup(root, "2001:db8:beef::1", depth=128)
        self.assertEqual((segment, value), ("2001:db8:8000::/34", {"net": "v6"}))

    def test_lookup_value_at(self):
        root = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        root = set_cidr(root, "10.1.0.0/16", {"b": 2})
        p, l = bits("10.1.0.0/16")
        self.assertEqual(tlookup_value_at(root, p, l, 32), {"b": 2})
        p, l = bits("10.2.0.0/16")
        self.assertEqual(tlookup_value_at(root, p, l, 32), {"a": 1})
        p, l = bits("9.0.0.0/8")
        self.assertIsNone(tlookup_value_at(root, p, l, 32))

    def test_combined_view_ipv4_only(self):
        v4 = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        root, depth, ip_version = combined_view(v4, EMPTY)
        self.assertEqual((depth, ip_version), (32, 4))
        self.assertIs(root, v4)

    def test_combined_view_grafts_ipv4_into_v6(self):
        v4 = set_cidr(EMPTY, "10.0.0.0/8", {"a": 1})
        v6 = set_cidr(EMPTY, "2001:db8::/32", {"net": "v6"}, depth=128)
        root, depth, ip_version = combined_view(v4, v6)
        self.assertEqual((depth, ip_version), (128, 6))
        # IPv4 10.9.8.7 maps to ::ffff:10.9.8.7
        mapped = int(ipaddress.ip_address("::ffff:10.9.8.7"))
        prefix, plen, value = None, None, None
        prefix, plen, value = __import__("policy.trie", fromlist=["tlookup"]).tlookup(
            root, mapped, 128)
        self.assertEqual(value, {"a": 1})
        self.assertEqual(plen, 96 + 8)
        # IPv6 entries are untouched
        _, _, value = __import__("policy.trie", fromlist=["tlookup"]).tlookup(
            root, int(ipaddress.ip_address("2001:db8::1")), 128)
        self.assertEqual(value, {"net": "v6"})


if __name__ == "__main__":
    unittest.main()
