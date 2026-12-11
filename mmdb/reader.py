"""Safe MaxMind DB v2.0 (.mmdb) reader and validator.

Loading an external database fully validates it before anything is trusted:

* the metadata tail marker ``0xABCDEF`` + ``"MaxMind.com"`` is present;
* the data section and metadata are separated by 16 zero bytes;
* the IPv4/IPv6 search tree is at most 32/128 levels deep and acyclic
  (a corrupt tree or chained node pointers can otherwise loop a lookup
  forever);
* the data section contains only UTF-8 strings, booleans, unsigned integers,
  maps and *single-hop* pointers (a pointer may never point at another
  pointer), with every offset bounds-checked.

Any violation or truncated tail raises :class:`~mmdb.errors.MMDBError`
carrying the byte offset and the reason.  The parser is iterative and
bounds-checked throughout, so a malformed database can neither hang nor
crash the process.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from .encoder import (
    MARKER,
    SEPARATOR_LEN,
    TYPE_ARRAY,
    TYPE_BOOLEAN,
    TYPE_BYTES,
    TYPE_CONTAINER,
    TYPE_DOUBLE,
    TYPE_END_MARKER,
    TYPE_EXTENDED,
    TYPE_FLOAT,
    TYPE_INT32,
    TYPE_MAP,
    TYPE_POINTER,
    TYPE_UINT16,
    TYPE_UINT32,
    TYPE_UINT64,
    TYPE_UINT128,
    TYPE_UTF8,
    UINT_LIMITS,
)
from .errors import MMDBError

RECORD_SIZES = (24, 28, 32)
MAX_NESTING = 100

_TYPE_NAMES = {
    TYPE_POINTER: "pointer",
    TYPE_UTF8: "utf8_string",
    TYPE_DOUBLE: "double",
    TYPE_BYTES: "bytes",
    TYPE_UINT16: "uint16",
    TYPE_UINT32: "uint32",
    TYPE_MAP: "map",
    TYPE_INT32: "int32",
    TYPE_UINT64: "uint64",
    TYPE_UINT128: "uint128",
    TYPE_ARRAY: "array",
    TYPE_CONTAINER: "container",
    TYPE_END_MARKER: "end_marker",
    TYPE_BOOLEAN: "boolean",
    TYPE_FLOAT: "float",
}


class Metadata(NamedTuple):
    node_count: int
    record_size: int
    ip_version: int
    database_type: str
    build_epoch: int
    description: Dict[str, str]
    languages: List[str]
    binary_format_major: int
    binary_format_minor: int


class ParsedDB(NamedTuple):
    metadata: Metadata
    #: list of (prefix_int, prefix_len, record) for every non-empty leaf
    entries: List[Tuple[int, int, Dict[str, Any]]]
    search_tree_size: int
    data_size: int
    #: number of pointers resolved while decoding (proves pointer reuse)
    pointer_count: int
    max_depth: int


class _Decoder:
    """Bounds-checked decoder for one section of the file."""

    def __init__(self, buf: bytes, start: int, end: int, *,
                 restricted: bool, pointers_allowed: bool):
        self.buf = buf
        self.start = start
        self.end = end
        self.restricted = restricted
        self.pointers_allowed = pointers_allowed
        self.cache: Dict[int, Any] = {}
        self.in_progress: set = set()
        self.pointer_count = 0

    # -- low-level bounded reads -------------------------------------------

    def _byte(self, pos: int) -> int:
        if pos < self.start or pos >= self.end:
            raise MMDBError(pos, "unexpected end of data (truncated)")
        return self.buf[pos]

    def _bytes(self, pos: int, n: int) -> bytes:
        if pos < self.start or pos + n > self.end:
            raise MMDBError(
                pos,
                f"truncated: need {n} byte(s), only "
                f"{max(0, self.end - pos)} available before end of section",
            )
        return self.buf[pos:pos + n]

    # -- cached entry points ------------------------------------------------

    def decode_record(self, abs_pos: int) -> Dict[str, Any]:
        """Decode a top-level data record; the result must be a map."""
        if abs_pos in self.cache:
            return self.cache[abs_pos]
        if abs_pos in self.in_progress:
            raise MMDBError(abs_pos, "cyclic data structure (record references itself)")
        self.in_progress.add(abs_pos)
        try:
            value, _ = self._decode_value(abs_pos, 0, no_pointer=False)
        finally:
            self.in_progress.discard(abs_pos)
        if not isinstance(value, dict):
            raise MMDBError(abs_pos, "top-level data record is not a map")
        self.cache[abs_pos] = value
        return value

    def resolve_pointer(self, abs_pos: int, depth: int) -> Any:
        """Resolve a pointer target, enforcing the single-hop rule."""
        if abs_pos in self.cache:
            return self.cache[abs_pos]
        if abs_pos in self.in_progress:
            raise MMDBError(abs_pos, "cyclic data structure (pointer references itself)")
        self.in_progress.add(abs_pos)
        try:
            # no_pointer=True: the target of a pointer may not itself be a
            # pointer, i.e. only single-hop pointers are legal.
            value, _ = self._decode_value(abs_pos, depth, no_pointer=True)
        finally:
            self.in_progress.discard(abs_pos)
        self.cache[abs_pos] = value
        return value

    # -- the actual decoder --------------------------------------------------

    def _read_size(self, sz: int, pos: int) -> Tuple[int, int]:
        if sz < 29:
            return sz, pos
        if sz == 29:
            return 29 + self._byte(pos), pos + 1
        if sz == 30:
            return 285 + int.from_bytes(self._bytes(pos, 2), "big"), pos + 2
        return 65821 + int.from_bytes(self._bytes(pos, 3), "big"), pos + 3

    def _read_pointer(self, sz: int, pos: int) -> Tuple[int, int]:
        kind = sz >> 3
        if kind == 0:
            return ((sz & 0x7) << 8) | self._byte(pos), pos + 1
        if kind == 1:
            return 2048 + (((sz & 0x7) << 16)
                           | int.from_bytes(self._bytes(pos, 2), "big")), pos + 2
        if kind == 2:
            return 526336 + (((sz & 0x7) << 24)
                             | int.from_bytes(self._bytes(pos, 3), "big")), pos + 3
        return int.from_bytes(self._bytes(pos, 4), "big"), pos + 4

    def _decode_value(self, pos: int, depth: int, no_pointer: bool,
                      collect: Optional[Dict[str, int]] = None):
        if depth > MAX_NESTING:
            raise MMDBError(pos, f"value nesting exceeds {MAX_NESTING} levels")
        start_pos = pos
        ctrl = self._byte(pos)
        type_num = ctrl >> 5
        size_bits = ctrl & 0x1F
        pos += 1
        if type_num == TYPE_EXTENDED:
            type_num = self._byte(pos) + 7
            pos += 1

        if type_num == TYPE_POINTER:
            if no_pointer or not self.pointers_allowed:
                raise MMDBError(start_pos,
                                "multi-hop pointer (pointer to pointer) is not allowed")
            target, pos = self._read_pointer(size_bits, pos)
            abs_target = self.start + target
            if abs_target >= self.end:
                raise MMDBError(
                    start_pos,
                    f"pointer target offset {target} is outside the section "
                    f"({self.end - self.start} bytes)",
                )
            self.pointer_count += 1
            return self.resolve_pointer(abs_target, depth + 1), pos

        if type_num == TYPE_BOOLEAN:
            if size_bits > 1:
                raise MMDBError(start_pos, f"invalid boolean value {size_bits}")
            return (size_bits == 1), pos

        size, pos = self._read_size(size_bits, pos)

        if type_num == TYPE_UTF8:
            raw = self._bytes(pos, size)
            try:
                return raw.decode("utf-8"), pos + size
            except UnicodeDecodeError as exc:
                raise MMDBError(pos, f"invalid UTF-8 string: {exc}") from exc

        if type_num in UINT_LIMITS:
            limit = UINT_LIMITS[type_num]
            if size > limit:
                raise MMDBError(
                    start_pos,
                    f"{_TYPE_NAMES[type_num]} value has {size} bytes (max {limit})",
                )
            return int.from_bytes(self._bytes(pos, size), "big"), pos + size

        if type_num == TYPE_MAP:
            result: Dict[str, Any] = {}
            for _ in range(size):
                key_pos = pos
                key, pos = self._decode_value(pos, depth + 1, no_pointer=False)
                if not isinstance(key, str):
                    raise MMDBError(key_pos, "map key is not a string")
                value_pos = pos
                value, pos = self._decode_value(pos, depth + 1, no_pointer=False)
                if collect is not None and depth == 0:
                    collect[key] = value_pos
                result[key] = value
            return result, pos

        if self.restricted:
            raise MMDBError(
                start_pos,
                f"unsupported data type '{_TYPE_NAMES.get(type_num, type_num)}' "
                "in policy record (allowed: string, boolean, unsigned integer, "
                "map, single-hop pointer)",
            )

        # Types accepted only in the (unrestricted) metadata section.
        if type_num == TYPE_DOUBLE:
            if size != 8:
                raise MMDBError(start_pos, f"double with invalid size {size}")
            return struct.unpack(">d", self._bytes(pos, 8))[0], pos + 8
        if type_num == TYPE_FLOAT:
            if size != 4:
                raise MMDBError(start_pos, f"float with invalid size {size}")
            return struct.unpack(">f", self._bytes(pos, 4))[0], pos + 4
        if type_num == TYPE_BYTES:
            return bytes(self._bytes(pos, size)), pos + size
        if type_num == TYPE_INT32:
            if size > 4:
                raise MMDBError(start_pos, f"int32 value has {size} bytes (max 4)")
            return int.from_bytes(self._bytes(pos, size), "big", signed=True), pos + size
        if type_num == TYPE_ARRAY:
            items = []
            for _ in range(size):
                item, pos = self._decode_value(pos, depth + 1, no_pointer=False)
                items.append(item)
            return items, pos
        raise MMDBError(
            start_pos,
            f"unsupported data type '{_TYPE_NAMES.get(type_num, type_num)}'",
        )


def _read_node(buf: bytes, off: int, record_size: int) -> Tuple[int, int]:
    if record_size == 24:
        return (int.from_bytes(buf[off:off + 3], "big"),
                int.from_bytes(buf[off + 3:off + 6], "big"))
    if record_size == 28:
        mid = buf[off + 3]
        left = (buf[off] << 20) | (buf[off + 1] << 12) | (buf[off + 2] << 4) | (mid >> 4)
        right = ((mid & 0xF) << 24) | (buf[off + 4] << 16) | (buf[off + 5] << 8) | buf[off + 6]
        return left, right
    return (int.from_bytes(buf[off:off + 4], "big"),
            int.from_bytes(buf[off + 4:off + 8], "big"))


def load(data: bytes) -> ParsedDB:
    """Validate and parse a MaxMind DB v2.0 file.

    Raises :class:`MMDBError` with byte offset and reason on any violation;
    returns a :class:`ParsedDB` on success.
    """
    buf = bytes(data)

    # 1. metadata tail marker: 0xABCDEF + "MaxMind.com"
    marker_at = buf.rfind(MARKER)
    if marker_at < 0:
        raise MMDBError(
            len(buf),
            "metadata tail marker 0xABCDEF 'MaxMind.com' not found "
            "(file truncated or not a MaxMind DB)",
        )

    # 2. 16-byte zero separator between data section and metadata
    sep_start = marker_at - SEPARATOR_LEN
    if sep_start < 0:
        raise MMDBError(0, "file too short for the 16-byte zero separator "
                           "that precedes the metadata marker")
    for i, byte in enumerate(buf[sep_start:marker_at]):
        if byte != 0:
            raise MMDBError(
                sep_start + i,
                f"separator byte is 0x{byte:02x}, expected 0x00 (the data "
                "section and metadata must be separated by 16 zero bytes)",
            )

    # 3. metadata map (must consume the file exactly to its end)
    meta_start = marker_at + len(MARKER)
    meta_decoder = _Decoder(buf, meta_start, len(buf),
                            restricted=False, pointers_allowed=False)
    field_offsets: Dict[str, int] = {}
    meta, end_pos = meta_decoder._decode_value(meta_start, 0, no_pointer=False,
                                               collect=field_offsets)
    if end_pos != len(buf):
        raise MMDBError(end_pos,
                        f"{len(buf) - end_pos} trailing byte(s) after the metadata")
    if not isinstance(meta, dict):
        raise MMDBError(meta_start, "metadata is not a map")

    def field_pos(name: str) -> int:
        return field_offsets.get(name, meta_start)

    def req_uint(name: str, minimum: int = 0) -> int:
        value = meta.get(name)
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise MMDBError(field_pos(name),
                            f"metadata field '{name}' must be an unsigned "
                            f"integer >= {minimum}, got {value!r}")
        return value

    major = req_uint("binary_format_major_version")
    if major != 2:
        raise MMDBError(field_pos("binary_format_major_version"),
                        f"unsupported binary format major version {major} (expected 2)")
    minor = req_uint("binary_format_minor_version")
    node_count = req_uint("node_count", 1)
    record_size = req_uint("record_size")
    if record_size not in RECORD_SIZES:
        raise MMDBError(field_pos("record_size"),
                        f"record_size must be one of 24/28/32, got {record_size}")
    ip_version = req_uint("ip_version")
    if ip_version not in (4, 6):
        raise MMDBError(field_pos("ip_version"),
                        f"ip_version must be 4 or 6, got {ip_version}")
    build_epoch = req_uint("build_epoch")
    database_type = meta.get("database_type")
    if not isinstance(database_type, str):
        raise MMDBError(field_pos("database_type"),
                        "metadata field 'database_type' must be a string")
    description = meta.get("description", {})
    if not isinstance(description, dict):
        raise MMDBError(field_pos("description"),
                        "metadata field 'description' must be a map")
    languages = meta.get("languages", [])
    if not isinstance(languages, list) or not all(isinstance(x, str) for x in languages):
        raise MMDBError(field_pos("languages"),
                        "metadata field 'languages' must be an array of strings")

    # 4. geometry: tree, data section, separator must fit inside the file
    max_depth = 32 if ip_version == 4 else 128
    node_bytes = record_size * 2 // 8
    search_tree_size = node_count * node_bytes
    if search_tree_size > sep_start:
        raise MMDBError(
            min(search_tree_size, len(buf)),
            f"search tree of {search_tree_size} bytes (node_count={node_count}, "
            f"record_size={record_size}) extends past the data-section "
            f"separator at offset {sep_start} (file truncated or metadata corrupt)",
        )
    data_start = search_tree_size
    data_size = sep_start - data_start

    # 5. iterative DFS over the tree with cycle + depth protection
    decoder = _Decoder(buf, data_start, sep_start,
                       restricted=True, pointers_allowed=True)
    entries: List[Tuple[int, int, Dict[str, Any]]] = []
    states = bytearray(node_count)  # 0 = unseen, 1 = on stack, 2 = done
    stack: List[Tuple[int, int, int, bool]] = [(0, 0, 0, False)]
    while stack:
        index, prefix, depth, exiting = stack.pop()
        node_off = index * node_bytes
        if exiting:
            states[index] = 2
            continue
        if depth > max_depth:
            raise MMDBError(
                node_off,
                f"search tree path exceeds the maximum depth of {max_depth} "
                f"for an IPv{ip_version} database (corrupt or cyclic tree)",
            )
        state = states[index]
        if state == 2:
            continue
        if state == 1:
            raise MMDBError(node_off,
                            f"cycle detected in the search tree at node {index}")
        states[index] = 1
        stack.append((index, prefix, depth, True))
        left, right = _read_node(buf, node_off, record_size)
        for bit, record in ((0, left), (1, right)):
            rec_off = node_off + (0 if bit == 0 else node_bytes // 2)
            if depth + 1 > max_depth and record != node_count:
                raise MMDBError(
                    rec_off,
                    f"search tree path exceeds the maximum depth of "
                    f"{max_depth} for an IPv{ip_version} database "
                    "(corrupt or cyclic tree)",
                )
            child_prefix = prefix | (1 << (max_depth - 1 - depth)) if bit else prefix
            if record < node_count:
                stack.append((record, child_prefix, depth + 1, False))
            elif record == node_count:
                continue  # empty leaf: no data for this network
            else:
                data_offset = record - node_count
                if data_offset >= data_size:
                    raise MMDBError(
                        rec_off,
                        f"data pointer {data_offset} is beyond the data "
                        f"section ({data_size} bytes)",
                    )
                entries.append((child_prefix, depth + 1,
                                decoder.decode_record(data_start + data_offset)))

    metadata = Metadata(
        node_count=node_count,
        record_size=record_size,
        ip_version=ip_version,
        database_type=database_type,
        build_epoch=build_epoch,
        description=description,
        languages=languages,
        binary_format_major=major,
        binary_format_minor=minor,
    )
    return ParsedDB(
        metadata=metadata,
        entries=entries,
        search_tree_size=search_tree_size,
        data_size=data_size,
        pointer_count=decoder.pointer_count,
        max_depth=max_depth,
    )
