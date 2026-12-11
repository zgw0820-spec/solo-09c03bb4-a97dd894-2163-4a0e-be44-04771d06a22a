"""Deterministic sample .mmdb files shipped with the policy library.

Includes legal databases (28-bit records with single-hop pointer reuse of
repeated strings and maps, plus 24/32-bit variants and an IPv6 database
with an IPv4-mapped network) and a set of malformed / truncated files that
the importer must reject with a byte offset and reason.
"""

from __future__ import annotations

import ipaddress
import json

from mmdb.encoder import MARKER, SEPARATOR_LEN, encode_pointer, encode_simple, pack_header
from mmdb.writer import export_mmdb, pack_node

from .trie import EMPTY, combined_view, make_leaf, tset

FIXED_EPOCH = 1_700_000_000  # deterministic samples

_RECORD_A = {
    "country": "CN",
    "score": 85,
    "active": True,
    "tags": {"env": "prod", "region": "cn-north", "segment": "gold"},
}
_RECORD_B = {
    "country": "CN",
    "score": 91,
    "active": False,
    "tags": {"env": "prod", "region": "cn-north", "segment": "gold"},  # == A's map
}
_RECORD_C = {
    "country": "US",
    "score": 10,
    "active": True,
    "tags": {"env": "dev", "region": "us-west", "segment": "bronze"},
}
_RECORD_V6_A = {"country": "CN", "score": 70, "active": True,
                "tags": {"env": "prod", "region": "cn-north", "segment": "gold"}}
_RECORD_V6_B = {"country": "JP", "score": 55, "active": False,
                "tags": {"env": "prod", "region": "cn-north", "segment": "gold"}}
_RECORD_MAPPED = {"country": "CN", "score": 60, "active": True,
                  "tags": {"env": "prod", "region": "cn-north", "segment": "gold"}}


def _trie(networks, depth):
    root = EMPTY
    for cidr, record in networks:
        net = ipaddress.ip_network(cidr)
        root = tset(root, int(net.network_address), net.prefixlen,
                    make_leaf(record), depth)
    return root


def _export_bytes(ipv4_root, ipv6_root, record_size, database_type):
    root, depth, ip_version = combined_view(ipv4_root, ipv6_root)
    return b"".join(export_mmdb(
        root,
        max_depth=depth,
        ip_version=ip_version,
        database_type=database_type,
        description="policy library sample",
        build_epoch=FIXED_EPOCH,
        record_size_override=record_size,
    ))


def _meta(node_count, record_size, ip_version):
    return {
        "binary_format_major_version": 2,
        "binary_format_minor_version": 0,
        "build_epoch": FIXED_EPOCH,
        "database_type": "SampleDB",
        "description": {"en": "hand-crafted malformed sample"},
        "ip_version": ip_version,
        "languages": ["en"],
        "node_count": node_count,
        "record_size": record_size,
    }


def _assemble(tree: bytes, data: bytes, meta: dict) -> bytes:
    return tree + data + b"\x00" * SEPARATOR_LEN + MARKER + encode_simple(meta)


def _v4_trie():
    return _trie([
        ("10.0.0.0/8", _RECORD_A),
        ("10.1.0.0/16", _RECORD_B),
        ("192.168.0.0/24", _RECORD_A),   # record-level reuse
        ("203.0.113.0/24", _RECORD_C),
    ], 32)


def _v6_trie():
    return _trie([
        ("2001:db8::/32", _RECORD_V6_A),
        ("2001:db8:dead::/48", _RECORD_V6_B),
        ("::ffff:10.0.0.0/104", _RECORD_MAPPED),  # IPv4-mapped network
    ], 128)


def _build() -> dict:
    valid_v4_28 = _export_bytes(_v4_trie(), EMPTY, 28, "SampleDB-v4-28")
    valid_v4_24 = _export_bytes(_v4_trie(), EMPTY, 24, "SampleDB-v4-24")
    valid_v4_32 = _export_bytes(_v4_trie(), EMPTY, 32, "SampleDB-v4-32")
    valid_v6_28 = _export_bytes(EMPTY, _v6_trie(), 28, "SampleDB-v6-28")

    # marker corrupted -> tail marker not found
    idx = valid_v4_28.rfind(MARKER)
    bad_magic = valid_v4_28[:idx] + b"\xab\xcd\xee" + valid_v4_28[idx + 3:]

    # non-zero separator byte -> separator violation
    bad_separator = (valid_v4_28[:idx - 16] + b"\x01" + valid_v4_28[idx - 15:])

    # tail cut inside the metadata map -> truncation
    bad_truncated = valid_v4_28[:-7]

    # cycle: node 0 -> node 1 -> node 0
    bad_cycle = _assemble(
        pack_node(1, 2, 24) + pack_node(0, 2, 24),
        b"",
        _meta(node_count=2, record_size=24, ip_version=4),
    )

    # chain of 34 nodes in an IPv4 database -> deeper than 32 levels
    chain = b"".join(
        pack_node(i + 1 if i < 33 else 34, 34, 24) for i in range(34)
    )
    bad_depth = _assemble(chain, b"", _meta(34, 24, 4))

    # data pointer -> pointer (multi-hop); offset 0 is a reserved pad byte
    data = b"\x00" + encode_pointer(3) + encode_pointer(1)
    bad_multihop = _assemble(pack_node(2, 1, 24), data, _meta(1, 24, 4))

    # data pointer past the end of the data section
    one_string = pack_header(3, 1) + b"x"
    bad_pointer_range = _assemble(pack_node(1 + 100, 1, 24), one_string,
                                  _meta(1, 24, 4))

    # -- recovery-oriented samples -------------------------------------------
    # A journal tail whose last transaction record was half-written (power
    # cut mid-append): no trailing newline, JSON never closed.
    journal_ok_prefix = (
        b'{"base":1,"created_at":1700000000.0,"description":"ok",'
        b'"family":"ipv4","idempotency_key":null,"kind":"txn",'
        b'"ops":[{"family":"ipv4","op":"replace","cidr":"10.0.0.0/8",'
        b'"record":{"plan":"gold"}}],"params_hash":null,"requested_base":1,'
        b'"vid":3}\n'
    )
    journal_tail_truncated = journal_ok_prefix + (
        b'{"created_at":1700000001.0,"description":"cut","family":"ipv4",'
        b'"idempotency_key":"k2","kind":"txn","ops":[{"fam'
    )
    journal_truncated_at = len(journal_ok_prefix)

    # An import payload was fully written (v2.mmdb) but the process died
    # before the journal recorded the commit: it is an unreferenced orphan.
    import_uncommitted = _assemble(
        pack_node(1, 2, 24),
        b"\x00"
        + pack_header(8, 1)
        + pack_header(3, 4) + b"plan"
        + pack_header(3, 4) + b"gold",
        _meta(node_count=1, record_size=24, ip_version=4),
    )

    # Compaction leftovers: a half-written checkpoint temp file plus a
    # journal rewrite that was prepared but never renamed into place.
    compaction_checkpoint_tmp = (
        b'{"created_at":1700000002.0,"floor":1,"kind":"checkpoint","latest":2}\n'
        b'{"created_at":1700000002.0,"description":"v1","extra":{"family":'
        b'"ipv4","ops_applied":1},"ipv4":[[167772160,8,{"plan":"gold"}]],'
    )
    compaction_journal_leftover = (
        b'{"created_at":1700000002.0,"description":"v1","extra":{"family":'
        b'"ipv4","ops_applied":1},"family":"ipv4","idempotency_key":null,'
        b'"kind":"txn","ops":[{"family":"ipv4","op":"replace",'
        b'"cidr":"10.0.0.0/8","record":{"plan":"gold"}}],'
        b'"params_hash":null,"requested_base":0,"vid":1}'
    )
    compaction_leftover_bundle = json.dumps({
        "checkpoint_tmp": compaction_checkpoint_tmp.decode("utf-8", "replace"),
        "journal_new": compaction_journal_leftover.decode("utf-8", "replace"),
    }, sort_keys=True).encode("utf-8")

    return {
        "valid-v4-28bit": {
            "description": "legal IPv4 database: 28-bit records, repeated "
                           "strings and maps reused via single-hop pointers",
            "expect": "ok",
            "reason": None,
            "data": valid_v4_28,
        },
        "valid-v4-24bit": {
            "description": "legal IPv4 database with 24-bit records",
            "expect": "ok",
            "reason": None,
            "data": valid_v4_24,
        },
        "valid-v4-32bit": {
            "description": "legal IPv4 database with 32-bit records",
            "expect": "ok",
            "reason": None,
            "data": valid_v4_32,
        },
        "valid-v6-28bit": {
            "description": "legal IPv6 database: 28-bit records, pointer "
                           "reuse, one IPv4-mapped network (::ffff:10.0.0.0/104)",
            "expect": "ok",
            "reason": None,
            "data": valid_v6_28,
        },
        "bad-magic": {
            "description": "metadata tail marker 0xABCDEF 'MaxMind.com' corrupted",
            "expect": "error",
            "reason": "marker",
            "data": bad_magic,
        },
        "bad-separator": {
            "description": "non-zero byte in the 16-byte zero separator",
            "expect": "error",
            "reason": "separator",
            "data": bad_separator,
        },
        "bad-truncated-tail": {
            "description": "file tail cut inside the metadata map",
            "expect": "error",
            "reason": "truncat",
            "data": bad_truncated,
        },
        "bad-cycle": {
            "description": "search tree cycle: node 0 -> node 1 -> node 0",
            "expect": "error",
            "reason": "cycle",
            "data": bad_cycle,
        },
        "bad-depth": {
            "description": "IPv4 search tree chained deeper than 32 levels",
            "expect": "error",
            "reason": "maximum depth",
            "data": bad_depth,
        },
        "bad-multihop-pointer": {
            "description": "data pointer points at another pointer (multi-hop)",
            "expect": "error",
            "reason": "multi-hop",
            "data": bad_multihop,
        },
        "bad-pointer-range": {
            "description": "data pointer past the end of the data section",
            "expect": "error",
            "reason": "beyond the data section",
            "data": bad_pointer_range,
        },
        "recovery-journal-tail-halfwrite": {
            "description": "journal tail cut mid-record by a power loss: the "
                           "last transaction is incomplete (no newline, "
                           "unterminated JSON)",
            "expect": "recovery",
            "reason": "truncated journal tail",
            "artifact": "journal.jsonl",
            "filename": "recovery/journal.jsonl",
            "truncate_offset": journal_truncated_at,
            "data": journal_tail_truncated,
        },
        "recovery-uncommitted-import": {
            "description": "import payload written to imports/v2.mmdb but the "
                           "journal never recorded the commit (orphan package)",
            "expect": "recovery",
            "reason": "unreferenced import package",
            "artifact": "imports/v2.mmdb",
            "filename": "recovery/v2.mmdb.orphan",
            "data": import_uncommitted,
        },
        "recovery-compaction-leftover": {
            "description": "compaction checkpoint.jsonl.tmp and journal.jsonl.new "
                           "left behind by a crash before the atomic rename",
            "expect": "recovery",
            "reason": "compaction leftovers",
            "artifact": "checkpoint.jsonl.tmp + journal.jsonl.new",
            "filename": "recovery/checkpoint.jsonl.tmp",
            "files": {
                "recovery/checkpoint.jsonl.tmp": compaction_checkpoint_tmp,
                "recovery/journal.jsonl.new": compaction_journal_leftover,
            },
            # served payload is the JSON bundle describing both files
            "data": compaction_leftover_bundle,
        },
    }


_CACHE = None


def build_samples() -> dict:
    """All samples, built once and cached (deterministic bytes)."""
    global _CACHE
    if _CACHE is None:
        _CACHE = _build()
    return _CACHE


def manifest() -> list:
    """Sample metadata without the binary payloads."""
    out = []
    for name, info in sorted(build_samples().items()):
        item = {
            "name": name,
            "filename": info.get("filename", f"{name}.mmdb"),
            "description": info["description"],
            "expect": info["expect"],
            "reason_substring": info["reason"],
            "size": len(info["data"]),
        }
        for key in ("artifact", "truncate_offset"):
            if key in info:
                item[key] = info[key]
        out.append(item)
    return out
