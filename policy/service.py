"""HTTP API for the policy library.

Routes
------
GET  /healthz                          liveness probe
GET  /v1/versions                      list versions (>= compaction floor)
POST /v1/revisions                     legacy single-family CIDR batch
POST /v1/transactions                  dual-stack atomic batch (idempotent)
POST /v1/import?description=...        import + validate an external .mmdb
GET  /v1/versions/{id}                 version metadata
GET  /v1/versions/{id}/lookup?ip=...   per-version IP lookup
GET  /v1/versions/{id}/entries         list networks of a version
GET  /v1/versions/{id}/export          stream the version as .mmdb
POST /v1/versions/{id}/lock            pin a version as a readable snapshot
POST /v1/snapshots/{token}/unlock      release a snapshot
GET  /v1/snapshots                     list live snapshots
POST /v1/compact                       advance the compaction floor
POST /v1/recover                       re-run crash recovery / cleanup
GET  /v1/status                        floor, latest, snapshots, recovery
GET  /v1/lookup?ip=...                 lookup in the latest version
GET  /v1/samples                       list shipped sample databases
GET  /v1/samples/{name}                download one sample .mmdb

Transactions accept ``Idempotency-Key`` as a header or
``idempotency_key`` in the body; retrying the same key with the same
parameters returns the original version (HTTP 200 instead of 201), a
different parameter set gets ``409 idempotency_conflict``.  A transaction
whose ``base_version`` is below the latest version either merges atomically
onto the latest version or is rejected with ``409 conflict`` and the list
of changed target CIDRs.  Read/export/lock/new-transaction calls naming a
version below the floor are rejected with ``409 below_floor`` unless they
present a snapshot token (``?snapshot=...``).
"""


from __future__ import annotations

import json
import re
import sys
import traceback
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

from mmdb.errors import MMDBError
from mmdb.writer import export_mmdb

from .errors import StoreError
from .records import RecordError
from .samples import build_samples, manifest
from .store import BatchError
from .trie import combined_view

MAX_IMPORT_BYTES = 512 * 1024 * 1024
MAX_JSON_BYTES = 64 * 1024 * 1024

_VERSION_RE = re.compile(
    r"^/v1/versions/(\d+)(?:/(lookup|export|entries|lock))?$")
_SNAPSHOT_RE = re.compile(r"^/v1/snapshots/([A-Za-z0-9_-]+)/unlock$")


def _token(query) -> str:
    return query.get("snapshot", [None])[0]


class PolicyHandler(BaseHTTPRequestHandler):
    server_version = "PolicyDB/1.0"

    # -- plumbing -----------------------------------------------------------

    @property
    def store(self):
        return self.server.store

    def log_message(self, fmt, *args):  # keep stderr tidy but traceable
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _send_json(self, code: int, obj) -> None:
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, code: int, data: bytes, filename: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, code: int, err_code: str, message: str, **extra) -> None:
        payload = {"error": {"code": err_code, "message": message}}
        payload["error"].update(extra)
        self._send_json(code, payload)

    def _read_body(self, limit: int):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            self._error(400, "bad_request", "invalid Content-Length")
            return None
        if length > limit:
            self._error(413, "too_large",
                        f"body exceeds the {limit}-byte limit")
            return None
        return self.rfile.read(length) if length else b""

    # -- routing --------------------------------------------------------------

    def _dispatch(self, method: str) -> None:
        try:
            self._route(method)
        except MMDBError as exc:
            self._error(422, "invalid_mmdb", str(exc),
                        offset=exc.offset, reason=exc.reason)
        except StoreError as exc:
            self._error(exc.status, exc.code, exc.message, **exc.extra)
        except BatchError as exc:
            self._error(422, "batch_rejected", str(exc))
        except RecordError as exc:
            self._error(400, "invalid_record", str(exc))
        except KeyError as exc:
            self._error(404, "not_found", str(exc).strip("'"))
        except ValueError as exc:
            self._error(400, "bad_request", str(exc))
        except BrokenPipeError:
            pass  # client went away mid-stream; the process stays up
        except Exception:  # pragma: no cover - last-resort guard
            traceback.print_exc()
            try:
                self._error(500, "internal_error", "internal server error")
            except Exception:
                pass

    def _route(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if method == "GET" and path == "/healthz":
            self._send_json(200, {"ok": True, "latest_version": self.store.latest_id()})
            return
        if method == "GET" and path == "/":
            self._send_json(200, {
                "service": "policy-db",
                "api": "/v1",
                "latest_version": self.store.latest_id(),
            })
            return
        if method == "GET" and path == "/v1/versions":
            self._send_json(200, {"versions": self.store.list_versions(),
                                  "latest": self.store.latest_id()})
            return
        if method == "POST" and path == "/v1/revisions":
            self._handle_revision()
            return
        if method == "POST" and path == "/v1/transactions":
            self._handle_transaction()
            return
        if method == "POST" and path == "/v1/import":
            self._handle_import(query)
            return
        if method == "GET" and path == "/v1/lookup":
            self._handle_lookup(self.store.latest_id(), query)
            return
        if method == "POST" and path == "/v1/compact":
            self._handle_compact()
            return
        if method == "POST" and path == "/v1/recover":
            self._send_json(200, {"recovery": self.store.recover()})
            return
        if method == "GET" and path == "/v1/status":
            self._send_json(200, self.store.status())
            return
        if method == "GET" and path == "/v1/snapshots":
            self._send_json(200, {"snapshots": self.store.list_snapshots()})
            return
        match = _SNAPSHOT_RE.match(path)
        if match and method == "POST":
            self._send_json(200, self.store.unlock(match.group(1)))
            return
        if method == "GET" and path == "/v1/samples":
            self._send_json(200, {"samples": manifest()})
            return
        if method == "GET" and path.startswith("/v1/samples/"):
            self._handle_sample(path.rsplit("/", 1)[-1])
            return
        match = _VERSION_RE.match(path)
        if match:
            vid = int(match.group(1))
            action = match.group(2)
            if method == "GET" and action is None:
                self._send_json(200, {"version": self.store.get(
                    vid, token=_token(query)).meta()})
            elif method == "GET" and action == "lookup":
                self._handle_lookup(vid, query)
            elif method == "GET" and action == "export":
                self._handle_export(vid, query)
            elif method == "GET" and action == "entries":
                self._handle_entries(vid, query)
            elif method == "POST" and action == "lock":
                self._send_json(201, self.store.lock_version(vid))
            else:
                self._error(404, "not_found", f"no route for {method} {path}")
            return
        self._error(404, "not_found", f"no route for {method} {path}")

    # -- handlers ---------------------------------------------------------------

    def _handle_revision(self) -> None:
        raw = self._read_body(MAX_JSON_BYTES)
        if raw is None:
            return
        body = self._json_object(raw)
        if body is None:
            return
        base = body.get("base_version")
        if base is not None and not isinstance(base, int):
            self._error(400, "bad_request", "'base_version' must be an integer")
            return
        description = body.get("description", "")
        if not isinstance(description, str):
            self._error(400, "bad_request", "'description' must be a string")
            return
        version = self.store.revise(body.get("family"), body.get("ops"),
                                    base=base, description=description)
        self._send_json(201, {"version": version.meta()})

    def _json_object(self, raw):
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError as exc:
            self._error(400, "bad_request", f"invalid JSON body: {exc}")
            return None
        if not isinstance(body, dict):
            self._error(400, "bad_request", "request body must be a JSON object")
            return None
        return body

    def _handle_transaction(self) -> None:
        raw = self._read_body(MAX_JSON_BYTES)
        if raw is None:
            return
        body = self._json_object(raw)
        if body is None:
            return
        base = body.get("base_version")
        if base is not None and (isinstance(base, bool) or not isinstance(base, int)):
            self._error(400, "bad_request", "'base_version' must be an integer")
            return
        description = body.get("description", "")
        if not isinstance(description, str):
            self._error(400, "bad_request", "'description' must be a string")
            return
        family = body.get("family")
        if family is not None and not isinstance(family, str):
            self._error(400, "bad_request", "'family' must be a string")
            return
        key = self.headers.get("Idempotency-Key") or body.get("idempotency_key")
        if key is not None:
            if not isinstance(key, str) or not key or len(key) > 255:
                self._error(400, "bad_request",
                            "'idempotency_key' must be a non-empty string "
                            "(<= 255 characters)")
                return
        result = self.store.transaction(
            family, body.get("ops"), base=base, description=description,
            idempotency_key=key)
        payload = dict(result.payload)
        payload["replayed"] = not result.created
        self._send_json(201 if result.created else 200, payload)

    def _handle_import(self, query) -> None:
        description = query.get("description", [""])[0]
        key = self.headers.get("Idempotency-Key") or query.get(
            "idempotency_key", [None])[0]
        raw = self._read_body(MAX_IMPORT_BYTES)
        if raw is None:
            return
        if not raw:
            self._error(400, "bad_request", "empty body: expected a .mmdb file")
            return
        version, summary = self.store.import_mmdb(
            raw, description=description, idempotency_key=key)
        self._send_json(201, {"version": version.meta(), "import": summary})

    def _handle_lookup(self, vid: int, query) -> None:
        ip = query.get("ip", [None])[0]
        if ip is None:
            self._error(400, "bad_request", "missing 'ip' query parameter")
            return
        self._send_json(200, self.store.lookup(
            vid, ip, token=_token(query)))

    def _handle_entries(self, vid: int, query) -> None:
        family = query.get("family", [None])[0]
        if family is not None and family not in ("ipv4", "ipv6"):
            self._error(400, "bad_request", "'family' must be ipv4 or ipv6")
            return
        try:
            offset = max(0, int(query.get("offset", ["0"])[0]))
            limit = min(max(1, int(query.get("limit", ["1000"])[0])), 10000)
        except ValueError:
            self._error(400, "bad_request", "'offset' and 'limit' must be integers")
            return
        self._send_json(200, self.store.entries(
            vid, family, offset, limit, token=_token(query)))

    def _handle_compact(self) -> None:
        raw = self._read_body(MAX_JSON_BYTES)
        if raw is None:
            return
        body = self._json_object(raw)
        if body is None:
            return
        keep = body.get("keep")
        floor_version = body.get("floor_version")
        if keep is not None and (isinstance(keep, bool) or not isinstance(keep, int)):
            self._error(400, "bad_request", "'keep' must be an integer")
            return
        if (floor_version is not None
                and (isinstance(floor_version, bool)
                     or not isinstance(floor_version, int))):
            self._error(400, "bad_request", "'floor_version' must be an integer")
            return
        self._send_json(200, self.store.compact(keep=keep,
                                               floor_version=floor_version))

    def _handle_export(self, vid: int, query) -> None:
        token = _token(query)
        # Pin the version for the whole stream: the snapshot lease keeps it
        # readable even if compaction advances and releases it mid-export.
        version, lease = self.store.begin_export(vid, token=token)
        try:
            root, depth, ip_version = combined_view(version.ipv4, version.ipv6)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Disposition",
                             f'attachment; filename="policy-v{vid}.mmdb"')
            self.send_header("X-Policy-Version", str(vid))
            self.send_header("Connection", "close")
            self.end_headers()
            # Streamed: a slow downloader only occupies this one thread and
            # never blocks lookups or revisions against any version.
            try:
                for chunk in export_mmdb(
                        root,
                        max_depth=depth,
                        ip_version=ip_version,
                        database_type=version.extra.get("database_type",
                                                        "PolicyLibrary"),
                        description=version.description or f"policy-db v{vid}",
                        build_epoch=int(version.created_at)):
                    self.wfile.write(chunk)
            except (BrokenPipeError, ConnectionResetError):
                pass
            self.close_connection = True
        finally:
            self.store.end_export(lease)

    def _handle_sample(self, name: str) -> None:
        if name.endswith(".mmdb"):
            name = name[:-5]
        if not re.fullmatch(r"[a-z0-9-]+", name):
            self._error(404, "not_found", f"unknown sample {name!r}")
            return
        samples = build_samples()
        if name not in samples:
            self._error(404, "not_found", f"unknown sample {name!r}")
            return
        self._send_bytes(200, samples[name]["data"], f"{name}.mmdb")
