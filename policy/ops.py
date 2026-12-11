"""CIDR batch validation shared by the legacy revision API and the new
dual-stack transactions.

Validation is all-or-nothing: the first illegal op rejects the whole batch
(:class:`BatchError`), so callers can safely apply the parsed result.
"""

from __future__ import annotations

import ipaddress
from typing import List, Optional

from .records import RecordError, deep_merge, validate_record
from .trie import EMPTY, MAPPED_PREFIX_LEN, make_leaf, tlookup_value_at, tset

FAMILIES = ("ipv4", "ipv6")
MAX_DEPTH = {"ipv4": 32, "ipv6": 128}
OPS = ("replace", "merge", "clear")


class BatchError(ValueError):
    """A revision batch failed validation; nothing was applied."""


def parse_network(cidr, family: str, index: int):
    """Parse and validate one CIDR for a batch; raise BatchError if illegal."""
    if not isinstance(cidr, str):
        raise BatchError(f"ops[{index}]: 'cidr' must be a string, got {cidr!r}")
    try:
        net = ipaddress.ip_network(cidr, strict=True)
    except ValueError as exc:
        raise BatchError(f"ops[{index}]: illegal network {cidr!r}: {exc}") from exc
    want = 4 if family == "ipv4" else 6
    if net.version != want:
        raise BatchError(
            f"ops[{index}]: network {cidr!r} is IPv{net.version}, but the batch "
            f"family is '{family}' (batches are single-family)"
        )
    value = int(net.network_address)
    if (want == 6 and net.prefixlen >= MAPPED_PREFIX_LEN
            and (value >> (128 - MAPPED_PREFIX_LEN)) == 0xFFFF):
        raise BatchError(
            f"ops[{index}]: network {cidr!r} lies inside ::ffff:0.0.0.0/96, "
            "which is reserved for IPv4-mapped space"
        )
    return value, net.prefixlen


def validate_ops(family: str, ops) -> List[tuple]:
    """Validate a legacy single-family batch.

    Returns ``[(action, prefix, plen, record)]``; ``clear`` without a CIDR
    is returned as ``("clear_all", 0, 0, None)``.
    """
    if family not in FAMILIES:
        raise BatchError(f"'family' must be one of {FAMILIES}, got {family!r}")
    if not isinstance(ops, list):
        raise BatchError("'ops' must be a list")
    parsed = []
    for i, op in enumerate(ops):
        if not isinstance(op, dict):
            raise BatchError(f"ops[{i}]: must be an object, got {op!r}")
        action = op.get("op")
        if action not in OPS:
            raise BatchError(f"ops[{i}]: 'op' must be one of {OPS}, got {action!r}")
        cidr = op.get("cidr")
        if action in ("replace", "merge"):
            if cidr is None:
                raise BatchError(f"ops[{i}]: '{action}' requires a 'cidr'")
            prefix, plen = parse_network(cidr, family, i)
            if "record" not in op:
                raise BatchError(f"ops[{i}]: '{action}' requires a 'record'")
            record = op["record"]
            try:
                validate_record(record, path=f"ops[{i}].record")
            except RecordError as exc:
                raise BatchError(f"ops[{i}]: invalid record: {exc}") from exc
            parsed.append((action, prefix, plen, record))
        else:  # clear
            if cidr is None:
                parsed.append(("clear_all", 0, 0, None))
            else:
                prefix, plen = parse_network(cidr, family, i)
                parsed.append(("clear", prefix, plen, None))
    return parsed


def validate_transaction_ops(ops, default_family: Optional[str] = None):
    """Validate a dual-stack transaction batch.

    Each op may carry its own ``family``; when omitted, ``default_family`` is
    used.  Returns a list of dicts with normalized
    ``family``/``action``/``prefix``/``plen``/``record``/``cidr`` fields.
    """
    if not isinstance(ops, list):
        raise BatchError("'ops' must be a list")
    if default_family is not None and default_family not in FAMILIES:
        raise BatchError(f"'family' must be one of {FAMILIES}, got {default_family!r}")
    parsed = []
    for i, op in enumerate(ops):
        if not isinstance(op, dict):
            raise BatchError(f"ops[{i}]: must be an object, got {op!r}")
        family = op.get("family", default_family)
        if family not in FAMILIES:
            raise BatchError(
                f"ops[{i}]: 'family' must be one of {FAMILIES}, got {family!r}")
        action = op.get("op")
        if action not in OPS:
            raise BatchError(f"ops[{i}]: 'op' must be one of {OPS}, got {action!r}")
        cidr = op.get("cidr")
        if action in ("replace", "merge"):
            if cidr is None:
                raise BatchError(f"ops[{i}]: '{action}' requires a 'cidr'")
            prefix, plen = parse_network(cidr, family, i)
            if "record" not in op:
                raise BatchError(f"ops[{i}]: '{action}' requires a 'record'")
            record = op["record"]
            try:
                validate_record(record, path=f"ops[{i}].record")
            except RecordError as exc:
                raise BatchError(f"ops[{i}]: invalid record: {exc}") from exc
            parsed.append({"family": family, "action": action, "prefix": prefix,
                           "plen": plen, "record": record, "cidr": cidr})
        else:
            if cidr is None:
                parsed.append({"family": family, "action": "clear_all",
                               "prefix": 0, "plen": 0, "record": None,
                               "cidr": None})
            else:
                prefix, plen = parse_network(cidr, family, i)
                parsed.append({"family": family, "action": "clear", "prefix": prefix,
                               "plen": plen, "record": None, "cidr": cidr})
    return parsed


def apply_op(root, action: str, prefix: int, plen: int, record, depth: int):
    """Apply one parsed op to a trie root, returning the new root."""
    if action == "replace":
        return tset(root, prefix, plen, make_leaf(record), depth)
    if action == "merge":
        current = tlookup_value_at(root, prefix, plen, depth) or {}
        return tset(root, prefix, plen, make_leaf(deep_merge(current, record)), depth)
    if action == "clear":
        return tset(root, prefix, plen, EMPTY, depth)
    return EMPTY  # clear_all
