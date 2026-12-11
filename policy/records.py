"""Policy record validation and merging.

A policy record is a JSON-like object whose values are strings, booleans,
unsigned integers or nested objects of the same — exactly the types the
.mmdb data section supports.
"""

from __future__ import annotations

from mmdb.encoder import canon_key

UINT128_MAX = (1 << 128) - 1


class RecordError(ValueError):
    """A record failed schema validation."""


def validate_record(record, path: str = "$") -> None:
    """Raise :class:`RecordError` unless ``record`` is a valid policy record."""
    if not isinstance(record, dict):
        raise RecordError(f"{path}: record must be an object, got {type(record).__name__}")
    for key, value in record.items():
        if not isinstance(key, str) or not key:
            raise RecordError(f"{path}: record keys must be non-empty strings")
        _validate_value(value, f"{path}.{key}")


def _validate_value(value, path: str) -> None:
    if isinstance(value, bool) or isinstance(value, str):
        return
    if isinstance(value, int):
        if value < 0:
            raise RecordError(f"{path}: negative integers are not supported "
                              "(unsigned integers only)")
        if value > UINT128_MAX:
            raise RecordError(f"{path}: integer does not fit in uint128")
        return
    if isinstance(value, dict):
        validate_record(value, path)
        return
    raise RecordError(
        f"{path}: unsupported value type {type(value).__name__} "
        "(allowed: string, boolean, unsigned integer, object)"
    )


def canon(record):
    """Canonical hashable key for a record (see mmdb.encoder.canon_key)."""
    return canon_key(record)


def deep_merge(base: dict, patch: dict) -> dict:
    """Merge ``patch`` into ``base``; nested objects merge recursively,
    scalar values are overwritten.  Neither argument is modified."""
    merged = dict(base)
    for key, value in patch.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(value, dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged
