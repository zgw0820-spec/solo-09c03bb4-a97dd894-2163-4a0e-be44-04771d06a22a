"""Streaming MaxMind DB v2.0 writer.

The export is a generator: the search tree (the bulk of any database) is
emitted node-by-node with O(tree depth) memory, repeated strings and maps in
the data section are emitted once and reused through single-hop pointers,
and the narrowest of the 24/28/32-bit record widths that fits the database
is chosen.  Only the de-duplicated data section is buffered, so exporting a
large but sparse tree (e.g. scattered /128s inside a /8) adds well under
16 MiB of memory.

The tree is described by a duck-typed structure so this module stays
independent of the policy store:

* internal nodes expose ``left``, ``right`` and ``size`` (number of internal
  nodes in the subtree, counting the node itself);
* leaves expose ``value`` (a record dict or ``None``) and ``key`` (the
  canonical key of the value, see :func:`mmdb.encoder.canon_key`).
"""

from __future__ import annotations

from typing import Dict, Iterator, Optional

from .encoder import (
    MARKER,
    SEPARATOR_LEN,
    canon_key,
    encode_pointer,
    encode_simple,
    encode_uint,
    pack_header,
)

CHUNK = 1 << 16  # flush the tree stream every 64 KiB


def choose_record_size(max_value: int) -> int:
    """Smallest usable record width in bits (24, 28 or 32)."""
    for bits in (24, 28, 32):
        if max_value <= (1 << bits) - 1:
            return bits
    raise ValueError(
        f"database too large: record value {max_value} does not fit in 32 bits"
    )


def pack_node(left: int, right: int, record_size: int) -> bytes:
    """Pack one tree node (two records) at the given record width."""
    if record_size == 24:
        return bytes((
            (left >> 16) & 0xFF, (left >> 8) & 0xFF, left & 0xFF,
            (right >> 16) & 0xFF, (right >> 8) & 0xFF, right & 0xFF,
        ))
    if record_size == 28:
        return bytes((
            (left >> 20) & 0xFF, (left >> 12) & 0xFF, (left >> 4) & 0xFF,
            ((left & 0xF) << 4) | ((right >> 24) & 0xF),
            (right >> 16) & 0xFF, (right >> 8) & 0xFF, right & 0xFF,
        ))
    if record_size == 32:
        return left.to_bytes(4, "big") + right.to_bytes(4, "big")
    raise ValueError(f"unsupported record size {record_size}")


class DataSectionBuilder:
    """Builds the data section, de-duplicating strings and maps.

    The first occurrence of every distinct string or map is emitted inline;
    later occurrences are replaced by a single-hop pointer to the first
    copy.  The offsets table is shared between top-level records and nested
    values, so a nested map identical to a whole record reuses that record's
    offset too.

    Offset 0 is reserved (a single padding byte): a tree record equal to
    ``node_count`` means "empty", so data offsets must start at 1.
    """

    __slots__ = ("buf", "offsets")

    def __init__(self) -> None:
        self.buf = bytearray(b"\x00")  # offset 0 reserved; never referenced
        self.offsets: Dict[object, int] = {}

    def add_record(self, record: dict) -> int:
        """Register a top-level record, returning its data-section offset."""
        key = canon_key(record)
        offset = self.offsets.get(key)
        if offset is not None:
            return offset
        offset = len(self.buf)
        self.offsets[key] = offset
        self._write_map(record)
        return offset

    def _emit(self, value) -> None:
        if isinstance(value, bool):
            self.buf += pack_header(15, 1 if value else 0)
        elif isinstance(value, str):
            self._emit_deduped(("s", value), self._write_str, value)
        elif isinstance(value, int):
            self.buf += encode_uint(value)
        elif isinstance(value, dict):
            self._emit_deduped(canon_key(value), self._write_map, value)
        else:
            raise TypeError(f"cannot encode value of type {type(value).__name__}")

    def _emit_deduped(self, key, writer, value) -> None:
        offset = self.offsets.get(key)
        if offset is not None:
            self.buf += encode_pointer(offset)
            return
        self.offsets[key] = len(self.buf)
        writer(value)

    def _write_str(self, value: str) -> None:
        raw = value.encode("utf-8")
        self.buf += pack_header(3, len(raw))
        self.buf += raw

    def _write_map(self, mapping: dict) -> None:
        self.buf += pack_header(8, len(mapping))
        for key in sorted(mapping):
            self._emit(str(key))
            self._emit(mapping[key])


def _slot_value(leaf, node_count: int, record_offsets: Dict[object, int]) -> int:
    if leaf.value is None:
        return node_count  # empty leaf marker
    return node_count + record_offsets[leaf.key]


def _stream_tree(root, node_count: int, record_offsets: Dict[object, int],
                 record_size: int) -> Iterator[bytes]:
    """Emit tree nodes in pre-order with O(depth) memory.

    Node indices are assigned in pre-order, so a node's left subtree starts
    at ``index + 1`` and its right subtree at ``index + 1 + left.size``;
    because every internal node knows its subtree size, child indices are
    computed on the fly without any auxiliary table.
    """
    buf = bytearray()
    if not hasattr(root, "left"):
        value = _slot_value(root, node_count, record_offsets)
        buf += pack_node(value, value, record_size)
    else:
        stack = [(root, 0)]
        while stack:
            node, index = stack.pop()
            left, right = node.left, node.right
            left_index = index + 1
            right_index = left_index + (left.size if hasattr(left, "left") else 0)
            left_value = (left_index if hasattr(left, "left")
                          else _slot_value(left, node_count, record_offsets))
            right_value = (right_index if hasattr(right, "left")
                           else _slot_value(right, node_count, record_offsets))
            buf += pack_node(left_value, right_value, record_size)
            if len(buf) >= CHUNK:
                yield bytes(buf)
                buf = bytearray()
            if hasattr(right, "left"):
                stack.append((right, right_index))
            if hasattr(left, "left"):
                stack.append((left, left_index))
    if buf:
        yield bytes(buf)


def export_mmdb(root, *, max_depth: int, ip_version: int,
                database_type: str, description: str, build_epoch: int,
                record_size_override: Optional[int] = None,
                languages=("en",)) -> Iterator[bytes]:
    """Stream a complete .mmdb file for the given canonical tree.

    ``root`` follows the duck-typed node protocol described in the module
    docstring.  Yields ``bytes`` chunks: tree, data section, 16 zero bytes,
    metadata tail marker and metadata map.
    """
    node_count = root.size if hasattr(root, "left") else 1

    # Plan the data section first: tree records need the record offsets.
    # Only unique values are stored, so this stays small even for huge
    # sparse trees.
    builder = DataSectionBuilder()
    record_offsets: Dict[object, int] = {}
    stack = [root]
    while stack:
        node = stack.pop()
        if hasattr(node, "left"):
            stack.append(node.right)
            stack.append(node.left)
        elif node.value is not None and node.key not in record_offsets:
            record_offsets[node.key] = builder.add_record(node.value)

    data_size = len(builder.buf)
    max_value = node_count + data_size - 1 if data_size else node_count
    record_size = record_size_override or choose_record_size(max_value)
    if max_value > (1 << record_size) - 1:
        raise ValueError(
            f"record value {max_value} does not fit in {record_size} bits"
        )

    yield from _stream_tree(root, node_count, record_offsets, record_size)

    data = bytes(builder.buf)
    for i in range(0, len(data), CHUNK):
        yield data[i:i + CHUNK]

    metadata = encode_simple({
        "binary_format_major_version": 2,
        "binary_format_minor_version": 0,
        "build_epoch": int(build_epoch),
        "database_type": database_type,
        "description": {"en": description},
        "ip_version": ip_version,
        "languages": list(languages),
        "node_count": node_count,
        "record_size": record_size,
    })
    yield b"\x00" * SEPARATOR_LEN + MARKER + metadata
