"""Event records and the hash definition (DESIGN.md §8.2).

hash_n = SHA-256(JCS(body_n)), where body_n holds every field below except
``hash`` (and except the optional HMAC, which lives beside the record).
``prev_hash`` is inside the body, so the chain link is covered once.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .canon import canonical_bytes, normalize, sha256_hex

BODY_FIELDS = ("seq", "case_id", "type", "actor", "event_time", "record_time", "payload", "prev_hash")
GENESIS_TAG = "incman/genesis/v0"


_HEX64 = frozenset("0123456789abcdef")


def body_errors(body: Any) -> list[str]:
    """Type and shape problems of a decoded body; empty when it is well formed."""
    if not isinstance(body, dict):
        return ["body is not an object"]
    errors = []
    if set(body) != set(BODY_FIELDS):
        errors.append(f"fields {sorted(body)} != {sorted(BODY_FIELDS)}")
        return errors
    for name in ("seq", "event_time", "record_time"):
        value = body[name]
        if type(value) is not int or value < 0:
            errors.append(f"{name} must be a non-negative integer")
    for name in ("case_id", "type", "actor"):
        if not isinstance(body[name], str) or not body[name]:
            errors.append(f"{name} must be a non-empty string")
    prev = body["prev_hash"]
    if not isinstance(prev, str) or len(prev) != 64 or not set(prev) <= _HEX64:
        errors.append("prev_hash must be 64 lowercase hex characters")
    if not isinstance(body["payload"], dict):
        errors.append("payload must be an object")
    return errors


def genesis_hash(case_id: str) -> str:
    """Fixed ``prev_hash`` of a case's first record, derived from the case ID."""
    return sha256_hex(canonical_bytes({"genesis": GENESIS_TAG, "case_id": case_id}))


def hash_body(body: dict[str, Any]) -> str:
    return sha256_hex(canonical_bytes(body))


@dataclass(frozen=True)
class Event:
    seq: int
    case_id: str
    type: str
    actor: str
    event_time: int
    record_time: int
    payload: dict[str, Any]
    prev_hash: str
    hash: str
    mac: str | None = field(default=None, compare=False)

    def body(self) -> dict[str, Any]:
        return {name: getattr(self, name) for name in BODY_FIELDS}

    def canonical_body(self) -> bytes:
        return canonical_bytes(self.body())

    @classmethod
    def from_body(cls, body: dict[str, Any], hash_: str, mac: str | None = None) -> "Event":
        errors = body_errors(body)
        if errors:
            raise ValueError("malformed event body: " + "; ".join(errors))
        return cls(**{name: body[name] for name in BODY_FIELDS}, hash=hash_, mac=mac)


def build_event(
    *,
    seq: int,
    case_id: str,
    type: str,
    actor: str,
    event_time: int,
    record_time: int,
    payload: dict[str, Any],
    prev_hash: str,
) -> Event:
    """Normalise the body, compute its hash, and return the event."""
    body = normalize(
        {
            "seq": seq,
            "case_id": case_id,
            "type": type,
            "actor": actor,
            "event_time": event_time,
            "record_time": record_time,
            "payload": payload,
            "prev_hash": prev_hash,
        }
    )
    body.setdefault("payload", {})
    return Event.from_body(body, hash_body(body))
