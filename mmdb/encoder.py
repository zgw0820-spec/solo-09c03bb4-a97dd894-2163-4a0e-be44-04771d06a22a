"""MaxMind DB v2.0 wire-format constants and value encoders.

Only the data types the policy library supports are emitted: UTF-8 strings,
booleans, unsigned integers (16/32/64/128 bit), maps and single-hop pointers.
The metadata encoder additionally supports arrays (for the ``languages``
field).
"""

from __future__ import annotations

# File layout constants -----------------------------------------------------

#: Metadata tail marker: 0xABCDEF followed by the ASCII string "MaxMind.com".
MARKER = b"\xab\xcd\xefMaxMind.com"

#: Number of zero bytes separating the data section from the metadata.
SEPARATOR_LEN = 16

# Type numbers (control byte, top 3 bits) -----------------------------------

TYPE_EXTENDED = 1
TYPE_POINTER = 2
TYPE_UTF8 = 3
TYPE_DOUBLE = 4
TYPE_BYTES = 5
TYPE_UINT16 = 6
TYPE_UINT32 = 7
TYPE_MAP = 8
TYPE_INT32 = 9
TYPE_UINT64 = 10
TYPE_UINT128 = 11
TYPE_ARRAY = 12
TYPE_CONTAINER = 13
TYPE_END_MARKER = 14
TYPE_BOOLEAN = 15
TYPE_FLOAT = 16

UINT_LIMITS = {
    TYPE_UINT16: 2,
    TYPE_UINT32: 4,
    TYPE_UINT64: 8,
    TYPE_UINT128: 16,
}


def pack_header(type_num: int, size: int) -> bytes:
    """Control byte(s) for ``type_num`` with payload/pair count ``size``.

    Types > 7 use the extended-type form (control type 1 + one type byte).
    Sizes >= 29 use the standard 29/30/31 extended-size encodings.
    """
    if size < 0:
        raise ValueError("negative size")
    if size < 29:
        ctrl_size, tail = size, b""
    elif size < 286:  # 29 + 0xFF
        ctrl_size, tail = 29, bytes([size - 29])
    elif size < 65821:  # 285 + 0xFFFF
        ctrl_size, tail = 30, (size - 285).to_bytes(2, "big")
    else:
        ctrl_size, tail = 31, (size - 65821).to_bytes(3, "big")
    if type_num <= 7 and type_num != TYPE_EXTENDED:
        return bytes([(type_num << 5) | ctrl_size]) + tail
    return bytes([(TYPE_EXTENDED << 5) | ctrl_size, type_num - 7]) + tail


def encode_pointer(offset: int) -> bytes:
    """Encode a data-section pointer (always a direct, single-hop pointer)."""
    if offset < 0:
        raise ValueError("negative pointer offset")
    if offset < 1 << 11:  # 2048
        return bytes([(TYPE_POINTER << 5) | (offset >> 8), offset & 0xFF])
    if offset < 2048 + (1 << 19):  # 526336
        v = offset - 2048
        return bytes([(TYPE_POINTER << 5) | (1 << 3) | (v >> 16),
                      (v >> 8) & 0xFF, v & 0xFF])
    if offset < 526336 + (1 << 27):
        v = offset - 526336
        return bytes([(TYPE_POINTER << 5) | (2 << 3) | (v >> 24),
                      (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF])
    if offset < 1 << 32:
        return bytes([(TYPE_POINTER << 5) | (3 << 3)]) + offset.to_bytes(4, "big")
    raise ValueError(f"pointer offset {offset} does not fit in 32 bits")


def encode_uint(value: int) -> bytes:
    """Smallest unsigned-integer encoding for ``value``."""
    if value < 0:
        raise ValueError("only unsigned integers are supported")
    if value <= 0xFFFF:
        type_num, limit = TYPE_UINT16, 2
    elif value <= 0xFFFFFFFF:
        type_num, limit = TYPE_UINT32, 4
    elif value <= 0xFFFFFFFFFFFFFFFF:
        type_num, limit = TYPE_UINT64, 8
    elif value <= (1 << 128) - 1:
        type_num, limit = TYPE_UINT128, 16
    else:
        raise ValueError(f"integer {value} does not fit in uint128")
    nbytes = max(1, (value.bit_length() + 7) // 8) if value else 0
    return pack_header(type_num, nbytes) + value.to_bytes(nbytes, "big")


def encode_simple(value) -> bytes:
    """Encode a value with no pointer reuse (used for the metadata map)."""
    if isinstance(value, bool):
        return pack_header(TYPE_BOOLEAN, 1 if value else 0)
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return pack_header(TYPE_UTF8, len(raw)) + raw
    if isinstance(value, int):
        return encode_uint(value)
    if isinstance(value, dict):
        out = bytearray(pack_header(TYPE_MAP, len(value)))
        for key in sorted(value):
            out += encode_simple(str(key))
            out += encode_simple(value[key])
        return bytes(out)
    if isinstance(value, (list, tuple)):
        out = bytearray(pack_header(TYPE_ARRAY, len(value)))
        for item in value:
            out += encode_simple(item)
        return bytes(out)
    raise TypeError(f"cannot encode value of type {type(value).__name__}")


def canon_key(value):
    """Hashable canonical form of a record (or any record value).

    Used for record/value de-duplication and sibling-merge comparisons.
    Booleans and integers are kept distinct even though ``True == 1``.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return ("b", value)
    if isinstance(value, str):
        return ("s", value)
    if isinstance(value, int):
        return ("u", value)
    if isinstance(value, dict):
        return ("m", tuple((k, canon_key(v)) for k, v in sorted(value.items())))
    raise TypeError(f"cannot canonicalize value of type {type(value).__name__}")
