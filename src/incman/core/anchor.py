"""Anchors (DESIGN.md §5.5, §8.2).

H: every ``interval`` events, and at explicit checkpoints, append
   ``{case_id, seq, count, hash, record_time, anchored_at}`` to a separate
   append-only JSON Lines file. ``count`` is the number of records up to
   ``seq``. ``anchored_at`` (v0.2) is the anchor service's own clock when the
   line was written; it bounds the record times (DESIGN.md §5.5 ④). It is left
   out when the sink has no clock, and old lines without it still parse.
M: a per-record HMAC-SHA-256 over JCS({case_id, seq, hash}), stored in the
   record's ``mac`` column. The key should be held by the verifier only; in
   v0.1 the signer runs in the writer's process (see README limitations).
"""

from __future__ import annotations

import hmac
import hashlib
import json
import os
import re
from dataclasses import dataclass
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .canon import canonical_bytes
from .event import Event

MIN_KEY_BYTES = 32
KEY_ENV = "INCMAN_MAC_KEY"


class AnchorError(ValueError):
    pass


class HeadAnchorSink:
    """Method H: writes head hashes to an external append-only file."""

    def __init__(self, path: str | Path, interval: int = 8, clock: Callable[[], int] | None = None) -> None:
        if interval < 1:
            raise AnchorError("interval must be >= 1")
        self.path = Path(path)
        self.interval = interval
        self.clock = clock
        self._last: dict[str, int] = {}

    def on_append(self, event: Event) -> None:
        if (event.seq + 1) % self.interval == 0:
            self.checkpoint(event)

    def checkpoint(self, event: Event) -> None:
        if self._last.get(event.case_id) == event.seq:
            return
        record = {
            "case_id": event.case_id,
            "seq": event.seq,
            "count": event.seq + 1,
            "hash": event.hash,
            "record_time": event.record_time,
        }
        if self.clock is not None:
            record["anchored_at"] = self.clock()
        with self.path.open("ab") as fh:
            fh.write(canonical_bytes(record) + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        self._last[event.case_id] = event.seq


@dataclass(frozen=True)
class AnchorRecord:
    case_id: str
    seq: int
    count: int
    hash: str
    record_time: int
    line: int
    anchored_at: int | None = None


def read_anchors(path: str | Path, case_id: str | None = None) -> list[AnchorRecord]:
    out: list[AnchorRecord] = []
    for lineno, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data: dict[str, Any] = json.loads(line)
            rec = AnchorRecord(
                data["case_id"], data["seq"], data["count"], data["hash"], data["record_time"], lineno, data.get("anchored_at")
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise AnchorError(f"{path}:{lineno}: malformed anchor line") from exc
        if case_id is None or rec.case_id == case_id:
            out.append(rec)
    return out


class HmacSigner:
    """Method M: per-record HMAC-SHA-256."""

    def __init__(self, key: bytes) -> None:
        if len(key) < MIN_KEY_BYTES:
            raise AnchorError(f"HMAC key must be at least {MIN_KEY_BYTES} bytes")
        self._key = key

    def __call__(self, case_id: str, seq: int, hash_: str) -> str:
        msg = canonical_bytes({"case_id": case_id, "seq": seq, "hash": hash_})
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def check(self, case_id: str, seq: int, hash_: str, mac: str) -> bool:
        return hmac.compare_digest(self(case_id, seq, hash_).encode(), mac.encode("utf-8", "surrogatepass"))


_HEX = re.compile(r"^[0-9a-fA-F]+$")


def parse_hex_key(text: str) -> bytes:
    text = text.strip()
    if not _HEX.match(text) or len(text) % 2:
        raise AnchorError("HMAC key must be a hex string")
    key = bytes.fromhex(text)
    if len(key) < MIN_KEY_BYTES:
        raise AnchorError(f"HMAC key must be at least {MIN_KEY_BYTES} bytes ({2 * MIN_KEY_BYTES} hex chars)")
    return key


def load_key(path: str | Path | None = None, env: str = KEY_ENV) -> bytes | None:
    """Key from ``path`` if given, else from the environment variable, else None."""
    if path is not None:
        return parse_hex_key(Path(path).read_text(encoding="utf-8"))
    value = os.environ.get(env)
    return None if value is None else parse_hex_key(value)
