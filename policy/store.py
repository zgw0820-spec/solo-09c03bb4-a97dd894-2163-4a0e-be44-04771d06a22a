"""Versioned policy store.

Every import or revision batch derives a new, immutable version; older
versions stay queryable and exportable.  Validation is all-or-nothing: a
batch with an illegal CIDR (or any other invalid op) is rejected in full
and no new version is created.

On top of the legacy single-family revision flow this module implements:

* **Dual-stack atomic transactions** (:meth:`Store.transaction`) with an
  optional idempotency key and base version.  A transaction based on a
  stale version is merged onto the *latest* version only if the effective
  records inside every target CIDR are unchanged; otherwise the whole
  batch is rejected with a conflict report.  Same key + same parameters
  always return the original result, even across compaction and recovery.
* **Version snapshots** (:meth:`Store.lock_version` / :meth:`Store.unlock`)
  that keep a version readable after the compaction floor has advanced.
* **Online compaction** (:meth:`Store.compact`) that advances the floor
  without blocking reads, writes or slow exports, rewrites the journal into
  an atomic checkpoint and releases old versions and import payloads.
* **Crash recovery** (:meth:`Store.recover`) that tolerates a half-written
  journal tail and orphaned import/compaction leftovers, reports the
  truncation offset plus floor/latest version, and is idempotent.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import threading
import time
from typing import Dict, List, Optional, Tuple

from mmdb.encoder import canon_key
from mmdb.errors import MMDBError
from mmdb.reader import ParsedDB, load

from .errors import (
    BadRequestError,
    BelowFloorError,
    IdempotencyConflictError,
    NotFoundError,
    StoreError,
    VersionConflictError,
)
from .ops import (
    FAMILIES,
    MAX_DEPTH,
    BatchError,
    apply_op,
    validate_ops,
    validate_transaction_ops,
)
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

OPS = ("replace", "merge", "clear")
_JOURNAL_NAME = "journal.jsonl"
_CHECKPOINT_NAME = "checkpoint.jsonl"
_IMPORT_RE = re.compile(r"^v(\d+)\.mmdb$")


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


class _ReplayVersion:
    """Stand-in for a version that was compacted away but whose idempotent
    result must still be returned verbatim."""

    __slots__ = ("vid", "_meta")

    def __init__(self, meta: dict):
        self._meta = dict(meta)
        self.vid = meta["version"]

    def meta(self) -> dict:
        return dict(self._meta)


class TransactionResult:
    """Outcome of :meth:`Store.transaction` (also for idempotent replays)."""

    __slots__ = ("version", "payload", "created")

    def __init__(self, version, payload: dict, created: bool):
        self.version = version
        self.payload = payload
        self.created = created


def _dump_line(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _read_jsonl(path: str) -> Tuple[List[Tuple[dict, int]], Optional[int], int]:
    """Parse a JSONL file, tolerating a half-written tail.

    Returns ``(entries, truncate_offset, size)`` where ``entries`` is a list
    of ``(entry, line_start_offset)``.  A line that is incomplete, malformed
    or ends without a newline yields ``truncate_offset`` = its start offset;
    the caller truncates the file there so no half-written record is ever
    trusted.  A missing or unreadable file yields ``([], None, 0)`` so a
    damaged data directory can never abort startup.
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return [], None, 0
    entries: List[Tuple[dict, int]] = []
    pos = 0
    size = len(data)
    while pos < len(data):
        end = data.find(b"\n", pos)
        if end < 0:
            return entries, pos, size
        raw = data[pos:end]
        if not raw.strip():
            pos = end + 1
            continue
        try:
            entry = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return entries, pos, size
        if not isinstance(entry, dict):
            return entries, pos, size
        entries.append((entry, pos))
        pos = end + 1
    return entries, None, size


class Store:
    def __init__(self, data_dir: Optional[str] = None):
        self._lock = threading.RLock()
        #: serializes maintenance (compaction/recovery) so a recovery can't
        #: delete a checkpoint temp file that compaction is still writing.
        self._maint = threading.Lock()
        self._versions: Dict[int, Version] = {
            0: Version(0, None, "init", time.time(), "empty initial version",
                       EMPTY, EMPTY, {})
        }
        self._latest = 0
        self._floor = 0
        self._idem: Dict[str, dict] = {}
        self._snapshots: Dict[str, int] = {}
        self._leases: Dict[int, int] = {}
        self._token_seq = 0
        self._data_dir = data_dir
        self._journal = None
        self._journal_offset = 0
        self._journal_valid_offset = 0
        self.last_recovery: dict = {"status": "memory-only", "floor_version": 0,
                                    "latest_version": 0, "truncated_at": None,
                                    "removed": [], "warnings": []}
        if data_dir:
            try:
                os.makedirs(os.path.join(data_dir, "imports"), exist_ok=True)
                self.last_recovery = self._load_from_disk()
                self._journal = open(os.path.join(data_dir, _JOURNAL_NAME), "ab")
                self._journal_offset = self._journal.tell()
                self._journal_valid_offset = self._journal_offset
            except OSError as exc:
                # The service must stay alive even on an unusable volume.
                self.last_recovery = {
                    "status": "degraded", "floor_version": self._floor,
                    "latest_version": self._latest, "truncated_at": None,
                    "removed": [], "warnings": [f"data directory: {exc}"],
                }
                self._data_dir = None

    # -- introspection -------------------------------------------------------

    def latest_id(self) -> int:
        return self._latest

    def floor_id(self) -> int:
        return self._floor

    def status(self) -> dict:
        with self._lock:
            return {
                "floor_version": self._floor,
                "latest_version": self._latest,
                "versions": [self._versions[v].meta()
                             for v in sorted(self._versions) if v >= self._floor],
                "snapshots": sorted(self._snapshots),
                "leases": {str(v): n for v, n in sorted(self._leases.items())},
                "persistence": self._data_dir is not None,
                "recovery": self.last_recovery,
            }

    def get(self, vid: int, token: Optional[str] = None) -> Version:
        with self._lock:
            return self._get_locked(vid, token=token, action="read")

    def _get_locked(self, vid, token=None, action="read") -> Version:
        try:
            vid = int(vid)
        except (TypeError, ValueError):
            raise NotFoundError(f"version {vid} not found")
        if vid < self._floor:
            if token is None or self._snapshots.get(token) != vid:
                raise BelowFloorError(vid, self._floor, self._latest, action)
        version = self._versions.get(vid)
        if version is None:
            raise NotFoundError(f"version {vid} not found")
        return version

    def list_versions(self) -> List[dict]:
        with self._lock:
            return [self._versions[v].meta()
                    for v in sorted(self._versions) if v >= self._floor]

    def lookup(self, vid: int, ip: str, token: Optional[str] = None) -> dict:
        version = self.get(vid, token=token)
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

    def entries(self, vid: int, family: Optional[str], offset: int, limit: int,
                token: Optional[str] = None) -> dict:
        version = self.get(vid, token=token)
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

    # -- snapshots -------------------------------------------------------------

    def _acquire_locked(self, vid: int) -> str:
        self._token_seq += 1
        token = f"s{self._token_seq:x}"
        self._snapshots[token] = vid
        self._leases[vid] = self._leases.get(vid, 0) + 1
        return token

    def lock_version(self, vid: int) -> dict:
        """Pin a version so it stays readable after the floor advances."""
        with self._lock:
            version = self._get_locked(vid, action="lock")
            token = self._acquire_locked(version.vid)
            return {"snapshot": token, "version": version.meta()}

    def unlock(self, token: str) -> dict:
        """Release a snapshot; a retired version is freed with its payload."""
        with self._lock:
            vid = self._snapshots.pop(str(token), None)
            if vid is None:
                raise NotFoundError(f"snapshot {token!r} not found")
            remaining = self._leases.get(vid, 0) - 1
            removed = []
            if remaining > 0:
                self._leases[vid] = remaining
            else:
                self._leases.pop(vid, None)
                if vid < self._floor and vid in self._versions:
                    removed = self._purge_version_locked(vid)
            return {
                "released": str(token),
                "version": vid,
                "floor_version": self._floor,
                "latest_version": self._latest,
                "released_version": remaining <= 0,
                "removed_files": removed,
            }

    def list_snapshots(self) -> List[dict]:
        with self._lock:
            return [{"snapshot": token, "version": vid}
                    for token, vid in sorted(self._snapshots.items())]

    def begin_export(self, vid: int, token: Optional[str] = None) -> Tuple[Version, str]:
        """Pin a version for the duration of a streaming export."""
        with self._lock:
            if token is not None:
                if self._snapshots.get(str(token)) != int(vid):
                    raise NotFoundError(f"snapshot {token!r} does not lock "
                                        f"version {vid}")
            version = self._get_locked(vid, token=token, action="export")
            lease = self._acquire_locked(version.vid)
            return version, lease

    def end_export(self, lease: str) -> None:
        try:
            self.unlock(lease)
        except NotFoundError:  # pragma: no cover - defensive
            pass

    # -- legacy revisions ------------------------------------------------------

    def revise(self, family: str, ops, base: Optional[int] = None,
               description: str = "") -> Version:
        """Validate a single-family batch and derive a new version."""
        parsed = validate_ops(family, ops)
        with self._lock:
            base_version = self._get_locked(
                self._latest if base is None else base, action="transaction")
            root = base_version.ipv4 if family == "ipv4" else base_version.ipv6
            depth = MAX_DEPTH[family]
            for action, prefix, plen, record in parsed:
                root = apply_op(root, action, prefix, plen, record, depth)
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

    # -- dual-stack transactions ----------------------------------------------

    @staticmethod
    def _transaction_params_hash(family, parsed, base, description) -> str:
        canonical = {
            "family": family,
            "base_version": base,
            "description": description,
            "ops": [
                [p["family"], p["action"], p["prefix"], p["plen"],
                 canon_key(p["record"]) if p["record"] is not None else None]
                for p in parsed
            ],
        }
        raw = json.dumps(canonical, sort_keys=True, separators=(",", ":"),
                         default=str).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def transaction(self, family: Optional[str], ops, base: Optional[int] = None,
                    description: str = "",
                    idempotency_key: Optional[str] = None) -> TransactionResult:
        """Apply a dual-stack batch atomically; see module docstring."""
        parsed = validate_transaction_ops(ops, family)
        if base is not None and (isinstance(base, bool) or not isinstance(base, int)):
            raise BadRequestError("'base_version' must be an integer")
        params_hash = self._transaction_params_hash(family, parsed, base,
                                                    description)
        with self._lock:
            if idempotency_key is not None:
                prior = self._idem.get(idempotency_key)
                if prior is not None:
                    if prior["params_hash"] != params_hash:
                        raise IdempotencyConflictError(idempotency_key)
                    version = self._versions.get(prior["vid"])
                    if version is None:
                        version = _ReplayVersion(prior["result"]["version"])
                    return TransactionResult(version, dict(prior["result"]), False)

            base_eff = self._latest if base is None else base
            base_version = self._get_locked(base_eff, action="transaction")
            effective = base_version
            conflicts = []
            if base_eff < self._latest:
                latest_version = self._versions[self._latest]
                conflicts = self._find_conflicts(base_version, latest_version, parsed)
                if conflicts:
                    raise VersionConflictError(base_eff, self._latest, conflicts)
                effective = latest_version

            ipv4, ipv6 = effective.ipv4, effective.ipv6
            for p in parsed:
                if p["family"] == "ipv4":
                    ipv4 = apply_op(ipv4, p["action"], p["prefix"], p["plen"],
                                    p["record"], 32)
                else:
                    ipv6 = apply_op(ipv6, p["action"], p["prefix"], p["plen"],
                                    p["record"], 128)
            version = self._commit(
                kind="transaction",
                ipv4=ipv4,
                ipv6=ipv6,
                description=description,
                extra={"family": family or "mixed", "ops_applied": len(parsed),
                       "base_version": base_eff,
                       "merged_onto": effective.vid},
                journal_entry={
                    "kind": "txn", "base": effective.vid,
                    "requested_base": base_eff, "family": family,
                    "ops": ops, "description": description,
                    "idempotency_key": idempotency_key,
                    "params_hash": params_hash,
                },
            )
            payload = {"version": version.meta()}
            if idempotency_key is not None:
                self._idem[idempotency_key] = {
                    "params_hash": params_hash,
                    "vid": version.vid,
                    "result": payload,
                }
            return TransactionResult(version, payload, True)

    def _find_conflicts(self, base_version: Version, latest_version: Version,
                        parsed) -> List[dict]:
        conflicts = []
        for i, p in enumerate(parsed):
            root_b = base_version.ipv4 if p["family"] == "ipv4" else base_version.ipv6
            root_l = latest_version.ipv4 if p["family"] == "ipv4" else latest_version.ipv6
            depth = MAX_DEPTH[p["family"]]
            before = _clipped_segments(root_b, depth, p["prefix"], p["plen"])
            after = _clipped_segments(root_l, depth, p["prefix"], p["plen"])
            if before != after:
                changed = len(set(before.items()) ^ set(after.items()))
                conflicts.append({
                    "op_index": i,
                    "family": p["family"],
                    "cidr": p["cidr"],
                    "changed_segments": changed,
                })
        return conflicts

    # -- import ----------------------------------------------------------------

    @staticmethod
    def _parse_mmdb(data: bytes):
        parsed = load(data)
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
        return ipv4, ipv6, summary

    def import_mmdb(self, data: bytes, description: str = "",
                    idempotency_key: Optional[str] = None) -> Tuple[Version, dict]:
        """Validate an external .mmdb and derive a new version from it."""
        payload_hash = hashlib.sha256(bytes(data)).hexdigest()
        params_hash = hashlib.sha256(
            f"{payload_hash}\x00{description}".encode("utf-8")).hexdigest()
        with self._lock:
            if idempotency_key is not None:
                prior = self._idem.get(idempotency_key)
                if prior is not None:
                    if prior["params_hash"] != params_hash:
                        raise IdempotencyConflictError(idempotency_key)
                    version = self._versions.get(prior["vid"])
                    if version is None:
                        version = _ReplayVersion(prior["result"]["version"])
                    return version, dict(prior["result"]["import"])
        ipv4, ipv6, summary = self._parse_mmdb(data)  # may raise MMDBError
        with self._lock:
            if idempotency_key is not None:
                prior = self._idem.get(idempotency_key)
                if prior is not None:
                    if prior["params_hash"] != params_hash:
                        raise IdempotencyConflictError(idempotency_key)
                    version = self._versions.get(prior["vid"])
                    if version is None:
                        version = _ReplayVersion(prior["result"]["version"])
                    return version, dict(prior["result"]["import"])
            vid = self._latest + 1
            rel = os.path.join("imports", f"v{vid}.mmdb")
            if self._data_dir:
                self._write_import_file(rel, bytes(data))
            version = self._commit(
                kind="import",
                ipv4=ipv4,
                ipv6=ipv6,
                description=description,
                extra={"source": summary,
                       "database_type": summary["database_type"]},
                journal_entry={
                    "kind": "import", "vid": vid,
                    "description": description, "file": rel,
                    "idempotency_key": idempotency_key,
                    "params_hash": params_hash if idempotency_key else None,
                },
                forced_vid=vid,
            )
            if idempotency_key is not None:
                self._idem[idempotency_key] = {
                    "params_hash": params_hash,
                    "vid": vid,
                    "result": {"version": version.meta(), "import": summary},
                }
            return version, summary

    # -- commit + persistence ---------------------------------------------------

    def _commit(self, *, kind, ipv4, ipv6, description, extra, journal_entry,
                forced_vid=None, created_at=None, parent=None) -> Version:
        vid = forced_vid if forced_vid is not None else self._latest + 1
        if parent is None:
            parent = None if forced_vid == 0 else self._latest
        version = Version(vid, parent, kind,
                          created_at if created_at is not None else time.time(),
                          description, ipv4, ipv6, extra)
        if self._data_dir and journal_entry is not None:
            entry = dict(journal_entry)
            entry.update({"vid": vid, "created_at": version.created_at})
            self._journal_write(entry)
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
        _fsync_dir(os.path.dirname(path))

    def _journal_write(self, entry: dict) -> None:
        line = _dump_line(entry)
        self._journal.write(line)
        self._journal.flush()
        os.fsync(self._journal.fileno())
        self._journal_offset += len(line)
        self._journal_valid_offset = self._journal_offset

    # -- startup recovery -------------------------------------------------------

    def _load_from_disk(self) -> dict:
        data_dir = self._data_dir
        warnings: List[str] = []
        removed: List[str] = []
        truncations: List[dict] = []

        cp_entries, cp_trunc, cp_size = _read_jsonl(
            os.path.join(data_dir, _CHECKPOINT_NAME))
        if cp_trunc is not None:
            self._truncate_file(os.path.join(data_dir, _CHECKPOINT_NAME), cp_trunc)
            truncations.append({"file": _CHECKPOINT_NAME, "offset": cp_trunc})
        header = None
        if cp_entries and cp_entries[0][0].get("kind") == "checkpoint":
            header = cp_entries[0][0]
        if header is not None:
            self._floor = int(header.get("floor", 0))
            self._latest = int(header.get("latest", 0))
            if self._floor > 0 or self._latest > 0:
                self._versions.clear()
        for entry, _off in cp_entries:
            kind = entry.get("kind")
            if kind == "version":
                try:
                    v = self._version_from_entry(entry)
                    self._versions[v.vid] = v
                    self._latest = max(self._latest, v.vid)
                except Exception as exc:  # pragma: no cover - hostile checkpoint
                    warnings.append(f"checkpoint version {entry.get('vid')}: {exc}")
            elif kind == "idem":
                self._idem[entry["key"]] = {
                    "params_hash": entry["params_hash"],
                    "vid": entry.get("vid"),
                    "result": entry["result"],
                }

        jr_path = os.path.join(data_dir, _JOURNAL_NAME)
        jr_entries, jr_trunc, jr_size = _read_jsonl(jr_path)
        if jr_trunc is not None:
            self._truncate_file(jr_path, jr_trunc)
            truncations.append({"file": _JOURNAL_NAME, "offset": jr_trunc})
        replayed = 0
        for entry, off in jr_entries:
            try:
                if self._replay_entry(entry):
                    replayed += 1
            except Exception as exc:
                warnings.append(
                    f"journal entry at byte {off} ({entry.get('kind')!r}): {exc}")
        removed.extend(self._clean_leftovers())
        # Trust the versions actually materialized, not just the checkpoint
        # header: a partial checkpoint must never claim a version that is not
        # readable.
        self._latest = max(self._versions) if self._versions else 0
        # The floor must never sit above the oldest materialized version:
        # otherwise import payloads of versions that are actually gone would
        # be retained forever.  It also never exceeds latest.
        self._floor = min(self._floor, self._latest)
        status = "recovered" if (truncations or removed or warnings) else "clean"
        if not truncations and jr_trunc is None and jr_size == 0:
            status = "clean"
        return {
            "status": status,
            "floor_version": self._floor,
            "latest_version": self._latest,
            "truncated_at": truncations[-1]["offset"] if truncations else None,
            "truncated_file": truncations[-1]["file"] if truncations else None,
            "truncations": truncations,
            "replayed_entries": replayed,
            "removed": removed,
            "warnings": warnings,
        }

    @staticmethod
    def _truncate_file(path: str, offset: int) -> None:
        try:
            with open(path, "r+b") as fh:
                fh.truncate(offset)
                fh.flush()
                os.fsync(fh.fileno())
        except FileNotFoundError:  # pragma: no cover - defensive
            pass

    def _version_from_entry(self, entry: dict) -> Version:
        def build(items, depth):
            root = EMPTY
            for item in items:
                root = tset(root, int(item[0]), int(item[1]),
                            make_leaf(item[2]), depth)
            return root
        return Version(
            int(entry["vid"]), entry.get("parent"),
            entry.get("version_kind", entry.get("kind", "revision")),
            float(entry["created_at"]), entry.get("description", ""),
            build(entry.get("ipv4", []), 32), build(entry.get("ipv6", []), 128),
            dict(entry.get("extra", {})),
        )

    def _replay_entry(self, entry: dict) -> bool:
        kind = entry.get("kind")
        vid = int(entry["vid"])
        if vid in self._versions:
            return False  # already materialized by the checkpoint / earlier line
        if vid < self._floor:
            return False  # compacted away; never resurrect below the floor
        if kind == "import":
            path = os.path.join(self._data_dir, entry["file"])
            if not os.path.exists(path):
                raise FileNotFoundError(f"import payload {entry['file']} missing")
            with open(path, "rb") as fh:
                payload = fh.read()
            ipv4, ipv6, summary = self._parse_mmdb(payload)
            version = self._commit(
                kind="import", ipv4=ipv4, ipv6=ipv6,
                description=entry.get("description", ""),
                extra={"source": summary,
                       "database_type": summary["database_type"]},
                journal_entry=None, forced_vid=vid,
                created_at=entry["created_at"],
            )
            if entry.get("idempotency_key"):
                self._idem[entry["idempotency_key"]] = {
                    "params_hash": entry.get("params_hash"),
                    "vid": vid,
                    "result": {"version": version.meta(), "import": summary},
                }
            return True
        if kind == "revise":
            base = self._versions.get(int(entry["base"]))
            if base is None:
                raise KeyError(f"base version {entry['base']} is not available")
            family = entry["family"]
            parsed_ops = validate_ops(family, entry["ops"])
            root = base.ipv4 if family == "ipv4" else base.ipv6
            depth = MAX_DEPTH[family]
            for action, prefix, plen, record in parsed_ops:
                root = apply_op(root, action, prefix, plen, record, depth)
            self._commit(
                kind="revision",
                ipv4=root if family == "ipv4" else base.ipv4,
                ipv6=root if family == "ipv6" else base.ipv6,
                description=entry.get("description", ""),
                extra={"family": family, "ops_applied": len(parsed_ops)},
                journal_entry=None, forced_vid=vid,
                created_at=entry["created_at"], parent=int(entry["base"]),
            )
            return True
        if kind == "txn":
            base = self._versions.get(int(entry["base"]))
            if base is None and int(entry["base"]) == 0:
                base = self._versions.get(0)
            if base is None:
                raise KeyError(f"base version {entry['base']} is not available")
            parsed = validate_transaction_ops(entry["ops"], entry.get("family"))
            ipv4, ipv6 = base.ipv4, base.ipv6
            for p in parsed:
                if p["family"] == "ipv4":
                    ipv4 = apply_op(ipv4, p["action"], p["prefix"], p["plen"],
                                    p["record"], 32)
                else:
                    ipv6 = apply_op(ipv6, p["action"], p["prefix"], p["plen"],
                                    p["record"], 128)
            version = self._commit(
                kind="transaction", ipv4=ipv4, ipv6=ipv6,
                description=entry.get("description", ""),
                extra={"family": entry.get("family") or "mixed",
                       "ops_applied": len(parsed),
                       "base_version": int(entry.get("requested_base",
                                                     entry["base"])),
                       "merged_onto": int(entry["base"])},
                journal_entry=None, forced_vid=vid,
                created_at=entry["created_at"], parent=int(entry["base"]),
            )
            key = entry.get("idempotency_key")
            if key:
                self._idem[key] = {
                    "params_hash": entry.get("params_hash"),
                    "vid": vid,
                    "result": {"version": version.meta()},
                }
            return True
        raise ValueError(f"unknown journal entry kind {kind!r}")

    def _clean_leftovers(self) -> List[str]:
        """Remove compaction/import temp files and unreferenced payloads."""
        data_dir = self._data_dir
        removed: List[str] = []
        imports_dir = os.path.join(data_dir, "imports")
        try:
            names = os.listdir(data_dir)
        except FileNotFoundError:
            return removed
        for name in names:
            if name.endswith((".tmp", ".new", ".old")):
                path = os.path.join(data_dir, name)
                if os.path.isfile(path):
                    os.remove(path)
                    removed.append(name)
        try:
            import_names = os.listdir(imports_dir)
        except FileNotFoundError:
            import_names = []
        retained = set(self._versions) | set(self._leases)
        for name in import_names:
            path = os.path.join(imports_dir, name)
            match = _IMPORT_RE.match(name)
            if name.endswith(".tmp") or not os.path.isfile(path):
                try:
                    os.remove(path)
                    removed.append(f"imports/{name}")
                except OSError:
                    pass
                continue
            if match is None:
                continue
            vid = int(match.group(1))
            if vid not in retained:
                os.remove(path)
                removed.append(f"imports/{name}")
        return removed

    # -- public recovery --------------------------------------------------------

    def recover(self) -> dict:
        """Re-scan the data directory, drop partial tails and leftovers.

        Safe to call repeatedly and while serving.  Only bytes beyond the
        last *complete* journal record are truncated, so a record appended
        after startup is never lost; the journal is parsed again instead of
        trusting an in-memory offset that a concurrent restart could have
        invalidated.  Files no live version references are deleted.
        """
        if not self._data_dir:
            with self._lock:
                report = dict(self.last_recovery)
                report.update({"floor_version": self._floor,
                               "latest_version": self._latest})
                self.last_recovery = report
                return report
        with self._maint:
            return self._recover_locked()

    def _recover_locked(self) -> dict:
        removed: List[str] = []
        truncated_at = None
        with self._lock:
            self._journal.flush()
            os.fsync(self._journal.fileno())
            path = os.path.join(self._data_dir, _JOURNAL_NAME)
            size = os.path.getsize(path) if os.path.exists(path) else 0
            entries, tail, _ = _read_jsonl(path)
            if tail is not None and tail < size:
                self._truncate_file(path, tail)
                truncated_at = tail
                self._journal.close()
                self._journal = open(path, "ab")
                self._journal_offset = tail
                self._journal_valid_offset = tail
            for entry, offset in entries:
                try:
                    self._replay_entry(entry)
                except Exception as exc:
                    self.last_recovery.setdefault("warnings", []).append(
                        f"journal entry at byte {offset} "
                        f"({entry.get('kind')!r}): {exc}")
            if tail is None:
                self._journal_offset = size
                self._journal_valid_offset = size
            # A replay may have committed versions; never report a latest that
            # is behind what is now readable.
            self._latest = max(self._versions) if self._versions else 0
            removed = self._clean_leftovers()
            report = {
                "status": "recovered" if (removed or truncated_at is not None) else "clean",
                "floor_version": self._floor,
                "latest_version": self._latest,
                "truncated_at": truncated_at,
                "truncated_file": _JOURNAL_NAME if truncated_at is not None else None,
                "removed": removed,
                "warnings": [],
                "replayed_entries": 0,
            }
            self.last_recovery = report
            return report

    # -- compaction -------------------------------------------------------------

    def compact(self, keep: Optional[int] = None,
                floor_version: Optional[int] = None) -> dict:
        """Advance the compaction floor and rewrite the journal.

        ``floor_version`` pins the new floor explicitly; otherwise the newest
        ``keep`` versions (default 2) are retained.  The floor never moves
        backwards.  Running exports and locked snapshots keep their version
        in memory and on disk until released.
        """
        with self._maint:
            return self._compact_locked(keep, floor_version)

    def _compact_locked(self, keep, floor_version) -> dict:
        with self._lock:
            if floor_version is not None:
                if isinstance(floor_version, bool) or not isinstance(floor_version, int):
                    raise BadRequestError("'floor_version' must be an integer")
                if floor_version < self._floor:
                    raise BadRequestError(
                        f"floor_version {floor_version} is below the current "
                        f"floor {self._floor} (the floor never moves backwards)")
                if floor_version > self._latest:
                    raise BadRequestError(
                        f"floor_version {floor_version} is above the latest "
                        f"version {self._latest}")
                new_floor = floor_version
            else:
                if keep is None:
                    keep = 2
                if isinstance(keep, bool) or not isinstance(keep, int) or keep < 1:
                    raise BadRequestError("'keep' must be an integer >= 1")
                new_floor = max(self._floor, self._latest - keep + 1)
            mark = self._journal_offset
            leases = {v for v, n in self._leases.items() if n > 0}
            versions_snapshot = {
                vid: v for vid, v in self._versions.items()
                if vid >= new_floor or vid in leases
            }
            idem_snapshot = dict(self._idem)
            latest_snapshot = self._latest

        checkpoint_bytes = self._build_checkpoint(
            versions_snapshot, idem_snapshot, new_floor, latest_snapshot)

        if self._data_dir:
            cp_path = os.path.join(self._data_dir, _CHECKPOINT_NAME)
            tmp_path = cp_path + ".tmp"
            with open(tmp_path, "wb") as fh:
                fh.write(checkpoint_bytes)
                fh.flush()
                os.fsync(fh.fileno())
            with self._lock:
                self._journal.flush()
                os.fsync(self._journal.fileno())
                jr_path = os.path.join(self._data_dir, _JOURNAL_NAME)
                with open(jr_path, "rb") as fh:
                    fh.seek(mark)
                    delta = fh.read()
                new_path = jr_path + ".new"
                with open(new_path, "wb") as fh:
                    fh.write(delta)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, cp_path)
                self._journal.close()
                os.replace(new_path, jr_path)
                self._journal = open(jr_path, "ab")
                self._journal_offset = len(delta)
                self._journal_valid_offset = len(delta)
                _fsync_dir(self._data_dir)
                purged, retired, removed = self._advance_floor_locked(new_floor)
                removed = removed + self._clean_leftovers()
        else:
            with self._lock:
                purged, retired, removed = self._advance_floor_locked(new_floor)

        return {
            "floor_version": self._floor,
            "latest_version": self._latest,
            "retained_versions": sorted(
                v for v in self._versions if v >= self._floor),
            "purged_versions": purged,
            "retained_for_snapshots": sorted(retired),
            "removed_files": removed,
            "checkpoint_bytes": len(checkpoint_bytes),
        }

    def _advance_floor_locked(self, new_floor: int):
        """Move the floor; purge unreferenced versions and their payloads.

        Versions that still have a live snapshot/export lease are retired
        (no longer visible to new readers) but kept in memory until the last
        lease is released.
        """
        self._floor = new_floor
        removed: List[str] = []
        purged: List[int] = []
        retired: List[int] = []
        for vid in sorted(self._versions):
            if vid >= new_floor:
                continue
            if self._leases.get(vid, 0) > 0:
                retired.append(vid)
            else:
                removed.extend(self._purge_version_locked(vid))
                purged.append(vid)
        return purged, retired, removed

    def _purge_version_locked(self, vid: int) -> List[str]:
        self._versions.pop(vid, None)
        removed = []
        if self._data_dir:
            rel = os.path.join("imports", f"v{vid}.mmdb")
            path = os.path.join(self._data_dir, rel)
            try:
                os.remove(path)
                removed.append(f"imports/v{vid}.mmdb")
            except FileNotFoundError:
                pass
        return removed

    def _build_checkpoint(self, versions: Dict[int, Version],
                          idem: Dict[str, dict], floor: int,
                          latest: int) -> bytes:
        out = bytearray()
        out += _dump_line({"kind": "checkpoint", "floor": floor,
                           "latest": latest, "created_at": time.time()})
        for vid in sorted(versions):
            v = versions[vid]
            out += _dump_line({
                "kind": "version",
                "vid": v.vid,
                "parent": v.parent,
                "version_kind": v.kind,
                "created_at": v.created_at,
                "description": v.description,
                "extra": v.extra,
                "ipv4": [[p, l, r] for p, l, r in tentries(v.ipv4, 32)],
                "ipv6": [[p, l, r] for p, l, r in tentries(v.ipv6, 128)],
            })
        for key in sorted(idem):
            rec = idem[key]
            out += _dump_line({
                "kind": "idem",
                "key": key,
                "params_hash": rec.get("params_hash"),
                "vid": rec.get("vid"),
                "result": rec["result"],
            })
        return bytes(out)

    def close(self) -> None:
        with self._lock:
            if self._journal is not None:
                try:
                    self._journal.flush()
                    os.fsync(self._journal.fileno())
                except OSError:
                    pass
                self._journal.close()
                self._journal = None


def _clipped_segments(root, depth: int, prefix: int, plen: int) -> Dict[tuple, object]:
    """Map of (prefix, plen) -> record key covering ``prefix/plen``.

    The trie's leaves are canonical and disjoint, so for a target network
    every leaf is either inside it (kept as-is), contains it (collapsed to
    the target), or is disjoint (ignored).  Comparing two such maps decides
    whether the effective records inside the target are identical.
    """
    out: Dict[tuple, object] = {}
    for sp, sl, record in tentries(root, depth):
        if sl < plen:
            if (prefix >> (depth - sl)) == (sp >> (depth - sl)):
                out[(prefix, plen)] = canon_key(record)
        elif (sp >> (depth - plen)) == (prefix >> (depth - plen)):
            out[(sp, sl)] = canon_key(record)
    return out
