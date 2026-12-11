"""Versioned policy store.

Every import or revision batch derives a new, immutable version; older
versions stay queryable and exportable.  Validation is all-or-nothing: a
batch with an illegal CIDR (or any other invalid op) is rejected in full
and no new version is created.  When a data directory is configured, every
change is journaled (imports keep their original .mmdb payload) and
replayed on startup.
"""

from __future__ import annotations

import ipaddress
import json
import os
import threading
import time
from typing import List, Optional, Tuple

from mmdb.errors import MMDBError
from mmdb.reader import ParsedDB, load

from .records import RecordError, deep_merge, validate_record
from .trie import (
    EMPTY,
    MAPPED_PREFIX_INT,
    MAPPED_PREFIX_LEN,
    combined_view,
    is_empty,
    make_leaf,
    tentries,
    tlookup,
    tlookup_value_at,
    tset,
)

FAMILIES = ("ipv4", "ipv6")
MAX_DEPTH = {"ipv4": 32, "ipv6": 128}
OPS = ("replace", "merge", "clear")


class BatchError(ValueError):
    """A revision batch failed validation; nothing was applied."""


class Version:
    __slots__ = ("vid", "parent", "kind", "created_at", "description",
                 "ipv4", "ipv6", "extra")

    def __init__(self, vid, parent, kind, created_at, description,
                 ipv4, ipv6, extra):
        self.vid = vid
        self.parent = parent
        self.kind = kind
        self.created_at = created_at
        self.description = description
        self.ipv4 = ipv4
        self.ipv6 = ipv6
        self.extra = extra

    def meta(self) -> dict:
        return {
            "version": self.vid,
            "parent": self.parent,
            "kind": self.kind,
            "created_at": self.created_at,
            "description": self.description,
            "ipv4_networks": self.ipv4.count,
            "ipv6_networks": self.ipv6.count,
            **self.extra,
        }


def _parse_network(cidr, family: str, index: int) -> Tuple[int, int]:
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
    """Validate a whole batch; the first illegal op rejects everything."""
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
            prefix, plen = _parse_network(cidr, family, i)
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
                prefix, plen = _parse_network(cidr, family, i)
                parsed.append(("clear", prefix, plen, None))
    return parsed


class Store:
    def __init__(self, data_dir: Optional[str] = None):
        self._lock = threading.Lock()
        self._versions = {
            0: Version(0, None, "init", time.time(), "empty initial version",
                       EMPTY, EMPTY, {})
        }
        self._latest = 0
        self._data_dir = data_dir
        self._journal = None
        if data_dir:
            os.makedirs(os.path.join(data_dir, "imports"), exist_ok=True)
            self._replay(data_dir)
            self._journal = open(os.path.join(data_dir, "journal.jsonl"), "ab")

    # -- introspection -------------------------------------------------------

    def latest_id(self) -> int:
        return self._latest

    def get(self, vid: int) -> Version:
        try:
            return self._versions[int(vid)]
        except (KeyError, ValueError):
            raise KeyError(f"version {vid} not found")

    def list_versions(self) -> List[dict]:
        return [self._versions[v].meta() for v in sorted(self._versions)]

    def lookup(self, vid: int, ip: str) -> dict:
        version = self.get(vid)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"invalid IP address {ip!r}: {exc}") from exc
        if addr.version == 4:
            family, root, depth = "ipv4", version.ipv4, 32
            net_cls = ipaddress.IPv4Network
        else:
            family, root, depth = "ipv6", version.ipv6, 128
            net_cls = ipaddress.IPv6Network
        prefix, plen, record = tlookup(root, int(addr), depth)
        segment = None
        if record is not None or plen > 0 or not is_empty(root):
            segment = str(net_cls((prefix, plen)))
        return {
            "version": version.vid,
            "ip": str(addr),
            "family": family,
            "segment": segment,
            "record": record,
        }

    def entries(self, vid: int, family: Optional[str], offset: int, limit: int) -> dict:
        version = self.get(vid)
        out = {}
        for name, root, depth in (("ipv4", version.ipv4, 32),
                                  ("ipv6", version.ipv6, 128)):
            if family and family != name:
                continue
            net_cls = (ipaddress.IPv4Network if name == "ipv4"
                       else ipaddress.IPv6Network)
            items = []
            for i, (prefix, plen, record) in enumerate(tentries(root, depth)):
                if i < offset:
                    continue
                if len(items) >= limit:
                    break
                items.append({
                    "network": str(net_cls((prefix, plen))),
                    "record": record,
                })
            out[name] = {"total": root.count, "entries": items}
        return out

    # -- revisions -------------------------------------------------------------

    def revise(self, family: str, ops, base: Optional[int] = None,
               description: str = "") -> Version:
        """Validate a batch and derive a new version; reject illegal batches
        in full without touching any existing version."""
        parsed = validate_ops(family, ops)
        with self._lock:
            base_version = self.get(self._latest if base is None else base)
            root = base_version.ipv4 if family == "ipv4" else base_version.ipv6
            depth = MAX_DEPTH[family]
            for action, prefix, plen, record in parsed:
                if action == "replace":
                    root = tset(root, prefix, plen, make_leaf(record), depth)
                elif action == "merge":
                    current = tlookup_value_at(root, prefix, plen, depth) or {}
                    root = tset(root, prefix, plen,
                                make_leaf(deep_merge(current, record)), depth)
                elif action == "clear":
                    root = tset(root, prefix, plen, EMPTY, depth)
                else:  # clear_all
                    root = EMPTY
            return self._commit(
                kind="revision",
                ipv4=root if family == "ipv4" else base_version.ipv4,
                ipv6=root if family == "ipv6" else base_version.ipv6,
                description=description,
                extra={"family": family, "ops_applied": len(parsed)},
                journal_entry={
                    "kind": "revise", "base": base_version.vid, "family": family,
                    "ops": ops, "description": description,
                },
            )

    # -- import ----------------------------------------------------------------

    def import_mmdb(self, data: bytes, description: str = "") -> Tuple[Version, dict]:
        """Validate an external .mmdb and derive a new version from it.

        The file is fully validated before the new version is committed, so
        a rejected import leaves every existing version untouched.
        """
        parsed = load(data)  # raises MMDBError with offset + reason
        ipv4, ipv6 = EMPTY, EMPTY
        for prefix, plen, record in parsed.entries:
            leaf = make_leaf(record)
            if parsed.metadata.ip_version == 4:
                ipv4 = tset(ipv4, prefix, plen, leaf, 32)
            elif (plen >= MAPPED_PREFIX_LEN
                  and (prefix >> (128 - MAPPED_PREFIX_LEN)) == 0xFFFF):
                ipv4 = tset(ipv4, prefix & 0xFFFFFFFF, plen - MAPPED_PREFIX_LEN,
                            leaf, 32)
            else:
                ipv6 = tset(ipv6, prefix, plen, leaf, 128)
        summary = {
            "node_count": parsed.metadata.node_count,
            "record_size": parsed.metadata.record_size,
            "ip_version": parsed.metadata.ip_version,
            "database_type": parsed.metadata.database_type,
            "entries": len(parsed.entries),
            "pointers_resolved": parsed.pointer_count,
        }
        with self._lock:
            version = self._commit(
                kind="import",
                ipv4=ipv4,
                ipv6=ipv6,
                description=description,
                extra={"source": summary,
                       "database_type": parsed.metadata.database_type},
                journal_entry=None,
                import_payload=bytes(data),
            )
        return version, summary

    # -- commit + journal -------------------------------------------------------

    def _commit(self, *, kind, ipv4, ipv6, description, extra,
                journal_entry, import_payload=None, forced_vid=None,
                created_at=None) -> Version:
        vid = forced_vid if forced_vid is not None else self._latest + 1
        parent = None if forced_vid == 0 else self._latest
        version = Version(vid, parent, kind,
                          created_at if created_at is not None else time.time(),
                          description, ipv4, ipv6, extra)
        if self._data_dir and journal_entry is not None:
            entry = dict(journal_entry)
            entry.update({"vid": vid, "created_at": version.created_at})
            self._journal_write(entry)
        elif self._data_dir and import_payload is not None:
            rel = os.path.join("imports", f"v{vid}.mmdb")
            self._write_import_file(rel, import_payload)
            self._journal_write({
                "kind": "import", "vid": vid, "created_at": version.created_at,
                "description": description, "file": rel,
            })
        self._versions[vid] = version
        self._latest = max(self._latest, vid)
        return version

    def _write_import_file(self, rel: str, payload: bytes) -> None:
        path = os.path.join(self._data_dir, rel)
        tmp = path + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)

    def _journal_write(self, entry: dict) -> None:
        line = json.dumps(entry, sort_keys=True).encode("utf-8") + b"\n"
        self._journal.write(line)
        self._journal.flush()
        os.fsync(self._journal.fileno())

    def _replay(self, data_dir: str) -> None:
        path = os.path.join(data_dir, "journal.jsonl")
        if not os.path.exists(path):
            return
        with open(path, "rb") as fh:
            for lineno, raw in enumerate(fh, 1):
                raw = raw.strip()
                if not raw:
                    continue
                entry = json.loads(raw)
                if entry["kind"] == "import":
                    with open(os.path.join(data_dir, entry["file"]), "rb") as mf:
                        payload = mf.read()
                    parsed = load(payload)
                    ipv4, ipv6 = EMPTY, EMPTY
                    for prefix, plen, record in parsed.entries:
                        leaf = make_leaf(record)
                        if parsed.metadata.ip_version == 4:
                            ipv4 = tset(ipv4, prefix, plen, leaf, 32)
                        elif (plen >= MAPPED_PREFIX_LEN
                              and (prefix >> (128 - MAPPED_PREFIX_LEN)) == 0xFFFF):
                            ipv4 = tset(ipv4, prefix & 0xFFFFFFFF,
                                        plen - MAPPED_PREFIX_LEN, leaf, 32)
                        else:
                            ipv6 = tset(ipv6, prefix, plen, leaf, 128)
                    self._commit(
                        kind="import", ipv4=ipv4, ipv6=ipv6,
                        description=entry.get("description", ""),
                        extra={"source": {
                            "node_count": parsed.metadata.node_count,
                            "record_size": parsed.metadata.record_size,
                            "ip_version": parsed.metadata.ip_version,
                            "database_type": parsed.metadata.database_type,
                            "entries": len(parsed.entries),
                            "pointers_resolved": parsed.pointer_count,
                        }, "database_type": parsed.metadata.database_type},
                        journal_entry=None,
                        forced_vid=entry["vid"],
                        created_at=entry["created_at"],
                    )
                elif entry["kind"] == "revise":
                    parsed_ops = validate_ops(entry["family"], entry["ops"])
                    base = self.get(entry["base"])
                    family = entry["family"]
                    depth = MAX_DEPTH[family]
                    root = base.ipv4 if family == "ipv4" else base.ipv6
                    for action, prefix, plen, record in parsed_ops:
                        if action == "replace":
                            root = tset(root, prefix, plen, make_leaf(record), depth)
                        elif action == "merge":
                            current = tlookup_value_at(root, prefix, plen, depth) or {}
                            root = tset(root, prefix, plen,
                                        make_leaf(deep_merge(current, record)), depth)
                        elif action == "clear":
                            root = tset(root, prefix, plen, EMPTY, depth)
                        else:
                            root = EMPTY
                    self._commit(
                        kind="revision",
                        ipv4=root if family == "ipv4" else base.ipv4,
                        ipv6=root if family == "ipv6" else base.ipv6,
                        description=entry.get("description", ""),
                        extra={"family": family, "ops_applied": len(parsed_ops)},
                        journal_entry=None,
                        forced_vid=entry["vid"],
                        created_at=entry["created_at"],
                    )
                else:  # pragma: no cover - corrupt journal
                    raise ValueError(
                        f"journal line {lineno}: unknown kind {entry['kind']!r}"
                    )

    def close(self) -> None:
        if self._journal is not None:
            self._journal.close()
            self._journal = None
