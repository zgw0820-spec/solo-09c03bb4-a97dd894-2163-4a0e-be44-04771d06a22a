"""Store-level errors carrying their HTTP status and machine code.

The HTTP layer maps these directly; callers that use :mod:`policy.store`
directly can catch :class:`StoreError` and inspect ``status``/``code``.
"""

from __future__ import annotations


class StoreError(Exception):
    """Base class for a rejected store operation."""

    status = 400
    code = "bad_request"

    def __init__(self, message: str, **extra):
        self.message = str(message)
        self.extra = {k: v for k, v in extra.items() if v is not None}
        super().__init__(self.message)

    def payload(self) -> dict:
        out = {"code": self.code, "message": self.message}
        out.update(self.extra)
        return out


class BadRequestError(StoreError):
    status = 400
    code = "bad_request"


class NotFoundError(StoreError):
    status = 404
    code = "not_found"


class BelowFloorError(StoreError):
    """The version (or the transaction's base) is older than the compaction
    floor and is no longer available to new readers."""

    status = 409
    code = "below_floor"

    def __init__(self, version: int, floor: int, latest: int,
                 action: str = "read"):
        super().__init__(
            f"version {version} is below the compaction floor {floor}; "
            f"new {action}s are rejected (latest version is {latest})",
            version=version, floor_version=floor, latest_version=latest,
            action=action,
        )
        self.version = version
        self.floor = floor
        self.latest = latest


class VersionConflictError(StoreError):
    """A transaction's base version is stale for its target CIDRs."""

    status = 409
    code = "conflict"

    def __init__(self, base: int, latest: int, conflicts: list):
        super().__init__(
            f"base version {base} is older than latest version {latest} and "
            f"{len(conflicts)} target CIDR(s) changed in between",
            base_version=base, latest_version=latest, conflicts=conflicts,
        )
        self.base = base
        self.latest = latest
        self.conflicts = conflicts


class IdempotencyConflictError(StoreError):
    """The same idempotency key was reused with different parameters."""

    status = 409
    code = "idempotency_conflict"

    def __init__(self, key: str):
        super().__init__(
            f"idempotency key {key!r} was already used with different parameters",
            idempotency_key=key,
        )
        self.key = key
