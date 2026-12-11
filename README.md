# policy-db — versioned CIDR policy library with safe MaxMind DB import/export

A small policy-library service for gateways that load external
[MaxMind DB v2.0](https://maxmind.github.io/MaxMind-DB/) (`.mmdb`) files and
need **safe import**, **per-version CIDR revision**, **per-version IP lookup**
and **streaming re-export** of policy data.

Everything is implemented with the Python 3.11 standard library only — no
dependencies.

## Why the import is safe

A hostile or corrupt `.mmdb` can otherwise hang or crash a gateway (bad tree,
chained pointers). `mmdb.reader.load()` validates the whole file *before* it
becomes a version, iteratively and fully bounds-checked:

| Check | Rejection carries |
|---|---|
| metadata tail marker `0xABCDEF` + `"MaxMind.com"` present | byte offset + reason |
| 16 zero bytes separating data section and metadata | offset of first non-zero byte |
| IPv4/IPv6 search tree depth ≤ 32/128, acyclic (3-state DFS) | offset of the offending node/record slot |
| data section holds only strings, booleans, unsigned integers, maps and **single-hop** pointers (a pointer never points at a pointer) | offset of the offending value |
| every offset bounds-checked; truncated tails reported | offset where the file ran out |

Any violation rejects the import with `422 {"error": {"offset", "reason"}}`;
the process stays alive and every existing version is untouched.

## Atomic dual-stack transactions

The legacy `POST /v1/revisions` flow (below) is kept unchanged: one family
per batch, no idempotency.  For multi-control-plane deployments the
`POST /v1/transactions` route accepts a mixed IPv4/IPv6 batch that is
applied atomically:

```json
{
  "idempotency_key": "release-2026-12-11-01",  // optional, also Idempotency-Key header
  "base_version": 7,                            // optional, default: latest
  "description": "release 2026-12",
  "ops": [
    {"family": "ipv4", "op": "replace", "cidr": "10.0.0.0/8",
     "record": {"plan": "gold"}},
    {"family": "ipv6", "op": "replace", "cidr": "2001:db8::/32",
     "record": {"plan": "v6"}},
    {"family": "ipv4", "op": "merge", "cidr": "10.1.0.0/16",
     "record": {"score": 90}},
    {"family": "ipv6", "op": "clear"},
    {"family": "ipv4", "op": "clear", "cidr": "192.168.0.0/16"}
  ]
}
```

* **Idempotent retries** — the same key with the same parameters returns the
  original version (`200`, `"replayed": true`) and never creates a second
  version.  The same key with different parameters is
  `409 idempotency_conflict`.  Idempotency records are part of the journal
  and the compaction checkpoint, so a retry returns the original result
  across compaction and restart/recovery.  Parameters are compared after
  canonicalisation (family defaulting, IPv6 textual form, key order).
* **Stale bases** — when `base_version` is older than the latest version the
  transaction is rebased onto the latest version.  Before the merge every
  target CIDR is compared between the base and the latest version; if the
  effective records inside *any* target changed, the whole batch is
  `409 conflict` with the offending items:

  ```json
  {"error": {"code": "conflict", "base_version": 3, "latest_version": 9,
             "conflicts": [{"op_index": 0, "family": "ipv4",
                            "cidr": "10.0.0.0/8", "changed_segments": 2}]}}
  ```

  `clear` without a CIDR targets the whole family, so any change anywhere in
  that family is a conflict.  If nothing changed the batch is merged
  atomically onto the latest version (`merged_onto` in the version
  metadata), so concurrent unrelated transactions are not lost.
* **Atomic validation** — any illegal CIDR, wrong family, reserved
  `::ffff:0.0.0.0/96` prefix or unsupported record type rejects the entire
  batch with `422 batch_rejected`; nothing is applied.
* Canonical trie semantics are unchanged: complement preservation, folding
  of equal (or both-empty) complementary siblings, merged segments in
  lookups and exports.

## Snapshots, online compaction and recovery

`POST /v1/versions/{id}/lock` pins a version and returns a snapshot token
(`201 {"snapshot": "s1", "version": {...}}`).  Locked versions stay
readable with `?snapshot=<token>` on lookup / entries / export / metadata
even after the compaction floor has moved past them.  Release with
`POST /v1/snapshots/{token}/unlock`; the last release of a retired version
drops it from memory and deletes its import payload.

`POST /v1/compact` (body `{"keep": 2}` or `{"floor_version": 5}`) advances
the compaction floor online:

* readers, transactions and slow exports keep running; the floor update and
  the on-disk rewrite take the store lock only briefly,
* in-flight exports and locked snapshots keep their exact original version
  until released (the export handler pins a lease for the whole stream),
* the journal is folded into `checkpoint.jsonl` (+ the delta after the
  compaction mark), both written atomically via temp files and `fsync`,
* versions below the floor and their `imports/v*.mmdb` payloads are removed
  once no lease references them,
* new reads / exports / lock requests / transactions naming a version below
  the floor are rejected with `409 below_floor`.

`POST /v1/recover` (also run automatically at startup) repairs the data
directory in place: a journal tail that was cut mid-record (power loss
during append) is truncated at the last complete record and reported as
`truncated_at`; uncommitted import payloads and compaction leftovers
(`*.tmp`, `*.new`, `journal.jsonl.new`, orphan `imports/v*.mmdb`) are
removed; the response reports `floor_version`, `latest_version`, the
truncation offset and the removed files.  Recovery is idempotent and every
acknowledged transaction survives it.  `GET /v1/status` exposes the same
report plus live snapshots/leases.

## Versioned CIDR revisions

The store keeps immutable versions (`v0` is empty). Each accepted batch
derives a new version; older versions stay queryable and exportable.

`POST /v1/revisions`

```json
{
  "base_version": 3,                 // optional, default: latest
  "family": "ipv4",                  // batches are single-family
  "description": "release 2026-12",
  "ops": [
    {"op": "replace", "cidr": "10.0.0.0/8",  "record": {"plan": "gold"}},
    {"op": "merge",   "cidr": "10.1.0.0/16", "record": {"score": 90}},
    {"op": "clear",   "cidr": "10.2.0.0/16"},
    {"op": "clear"}                       // no cidr: clear the whole family
  ]
}
```

* **Validation is all-or-nothing** — one illegal CIDR (host bits set, bad
  prefix length, wrong family, …) rejects the whole batch (`422
  batch_rejected`) and no new version is created.
* Records are objects of strings, booleans, unsigned integers and nested
  objects — exactly the types the `.mmdb` data section supports.
* `replace` sets the record of an exact CIDR; `merge` deep-merges keys into
  the record currently effective at that CIDR; `clear` removes it.

### Canonical trie semantics

* **Complement preservation** — modifying a subnet splits the covering
  segment and copies its record, so complementary segments keep their
  original value: with `10.0.0.0/8 → A`, setting `10.1.0.0/16 → B` leaves
  `10.2.x.x` at `A`.
* **Sibling merge** — complementary siblings with equal records (or both
  empty) collapse into the parent segment, so lookups report the *merged*
  segment: setting `10.0.0.0/16` and `10.1.0.0/16` to the same record makes
  a lookup of `10.1.2.3` answer `10.0.0.0/15`.
* `GET /v1/versions/{id}/lookup?ip=…` returns exactly that merged segment
  and its record.

## Streaming export

`GET /v1/versions/{id}/export` streams a fresh `.mmdb`:

* repeated strings and maps are emitted once and reused through single-hop
  pointers (offset 0 of the data section is reserved so it can never alias
  the empty marker);
* the narrowest usable record width (24/28/32 bit) is chosen;
* the tree is emitted node-by-node with O(depth) memory — exporting
  scattered `/128`s inside a `/8` (≈40k tree nodes) adds ≈0.4 MiB, far
  under the 16 MiB budget;
* export works on an immutable snapshot in its own thread: a slow
  downloader never blocks lookups or revisions;
* re-importing an export yields the same networks and records
  (round-trip tested).

IPv4-only versions export as IPv4 databases (32-level tree); versions with
IPv6 networks export as IPv6 databases (128-level tree) with the IPv4 trie
grafted under `::ffff:0.0.0.0/96`. On import, mapped networks are split back
into the IPv4 family.

## HTTP API

| Method & path | Purpose |
|---|---|
| `GET /healthz` | liveness probe |
| `GET /v1/status` | floor, latest, snapshots, last recovery report |
| `GET /v1/versions` | list versions (floor and above) |
| `POST /v1/revisions` | derive a version from a single-family CIDR batch |
| `POST /v1/transactions` | atomic dual-stack batch, idempotent + base version |
| `POST /v1/import?description=…` | validate + import an external `.mmdb` |
| `GET /v1/versions/{id}` | version metadata |
| `GET /v1/versions/{id}/lookup?ip=…` | per-version lookup |
| `GET /v1/lookup?ip=…` | lookup in the latest version |
| `GET /v1/versions/{id}/entries?family=&offset=&limit=` | list networks |
| `GET /v1/versions/{id}/export` | stream the version as `.mmdb` |
| `POST /v1/versions/{id}/lock` | pin a version as a readable snapshot |
| `GET /v1/snapshots` · `POST /v1/snapshots/{token}/unlock` | list/release snapshots |
| `POST /v1/compact` | advance the compaction floor online |
| `POST /v1/recover` | re-run crash recovery / cleanup |
| `GET /v1/samples` · `GET /v1/samples/{name}` | shipped sample databases |

Errors are JSON: `{"error": {"code", "message", …}}`; import rejections add
`offset` and `reason`, conflicts add `base_version`, `latest_version` and
`conflicts`.  Versions below the floor are rejected with
`409 below_floor` unless read with a live snapshot token.

## Shipped samples

`samples/` (also served under `/v1/samples`, see `samples/manifest.json`):

* `valid-v4-28bit.mmdb` — 28-bit records, repeated strings/maps reused via
  single-hop pointers; `valid-v4-24bit.mmdb`, `valid-v4-32bit.mmdb`;
  `valid-v6-28bit.mmdb` (IPv6, one IPv4-mapped network).
* `bad-magic.mmdb`, `bad-separator.mmdb`, `bad-truncated-tail.mmdb`,
  `bad-cycle.mmdb`, `bad-depth.mmdb`, `bad-multihop-pointer.mmdb`,
  `bad-pointer-range.mmdb` — each rejected with offset + reason.
* `samples/recovery/` — reproducible crash-recovery fixtures:
  `journal.jsonl` (a complete transaction record followed by a tail cut
  mid-record; the manifest reports `truncate_offset`),
  `v2.mmdb.orphan` (an import payload no journal entry commits), and
  `checkpoint.jsonl.tmp` + `journal.jsonl.new` (the half-written checkpoint
  and journal rewrite left by a crash before the atomic rename).
  `tests/test_recovery.py` copies them into a real data directory and
  asserts the recovery report and confirmed-version survival.

Regenerate with `python3 scripts/make_samples.py`.

## Run

Locally:

```sh
python3 server.py --host 0.0.0.0 --port 8080 --data-dir /var/lib/policy-db
```

`--data-dir` is optional; when set, every change is journaled
(`journal.jsonl` + original `.mmdb` payloads) and replayed on restart.

Docker Compose:

```sh
docker compose up --build
# service on http://localhost:8080, versions persisted in the policy-data volume
```

## Test

```sh
python3 -m unittest discover -s tests -v
```

103 tests cover the validator (legal + hostile samples, hang-safety), the
writer (round-trip, minimal record width, pointer reuse, <16 MiB streaming
memory), the trie semantics, revision batches, journal replay, the HTTP API
(including slow-download isolation), and the newer surface: atomic
dual-stack transactions, idempotent retries across compaction/recovery,
stale-base conflict detection, snapshot locks, online compaction
(concurrency + <16 MiB sparse `/128` memory) and recovery from the shipped
abnormal artifacts.

## Layout

```
mmdb/        safe .mmdb reader/validator + streaming writer (format layer)
policy/      records, canonical trie, ops, versioned store, errors, HTTP API, samples
server.py    entry point
tests/       unittest suite
samples/     generated sample databases, recovery fixtures + manifest
scripts/     sample regeneration
Dockerfile, docker-compose.yml
```
