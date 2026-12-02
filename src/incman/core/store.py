"""Append-only SQLite event store (DESIGN.md §8.2).

Rows hold the JCS body text, its hash and an optional HMAC. SQLite triggers
reject UPDATE and DELETE. The triggers stop accidents and ordinary misuse
only: an attacker with file write access (A1 in DESIGN.md §5.5) can drop
them, which is why integrity rests on the hash chain and anchors.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from .event import Event, build_event, genesis_hash

SCHEMA_VERSION = "1"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    case_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    body TEXT NOT NULL,
    hash TEXT NOT NULL,
    mac TEXT,
    PRIMARY KEY (case_id, seq)
);
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
"""


class StoreError(RuntimeError):
    pass


class AppendObserver(Protocol):
    def on_append(self, event: Event) -> None: ...


MacFunction = Callable[[str, int, str], str]


@dataclass(frozen=True)
class RawRecord:
    """A row as stored, before any validation. Used by the verifier."""

    case_id: str
    seq: int
    body: str
    hash: str
    mac: str | None


class EventStore:
    """Event store. ``readonly=True`` opens an existing file without writing to it.

    Read-only mode uses SQLite's ``mode=ro`` URI, never creates the schema and
    refuses ``append``. Inspection commands (verify, timeline, export-log) use
    it so that checking a file, e.g. a forensic copy, cannot change it.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        mac: MacFunction | None = None,
        observers: Iterable[AppendObserver] = (),
        readonly: bool = False,
        shared: bool = False,
        busy_timeout_ms: int = 10_000,
    ) -> None:
        self.path = str(path)
        self.readonly = readonly
        if readonly:
            if not Path(self.path).is_file():
                raise StoreError(f"{self.path} does not exist")
            uri = Path(self.path).resolve().as_uri() + "?mode=ro"
            self._db = sqlite3.connect(uri, uri=True, isolation_level=None, check_same_thread=not shared)
            try:
                tables = {r[0] for r in self._db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
            except sqlite3.DatabaseError as exc:
                self._db.close()
                raise StoreError(f"{self.path} is not an incman event store ({exc})") from exc
            if "events" not in tables:
                self._db.close()
                raise StoreError(f"{self.path} is not an incman event store (no events table)")
        else:
            self._db = sqlite3.connect(self.path, isolation_level=None, check_same_thread=not shared)
            self._db.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
            self._db.executescript(_SCHEMA)
            self._db.execute("INSERT OR IGNORE INTO meta VALUES ('schema_version', ?)", (SCHEMA_VERSION,))
        self._mac = mac
        self._observers = list(observers)

    def close(self) -> None:
        self._db.close()

    @property
    def connection(self) -> sqlite3.Connection:
        """The underlying connection, for callers that keep derived tables (v0.3 workspace)."""
        return self._db

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """``BEGIN IMMEDIATE`` ... ``COMMIT``; rolls back on any exception (v0.3).

        IMMEDIATE takes SQLite's write lock up front, so two processes that
        append to the same case wait for each other instead of racing on
        ``head``. Observers still run inside the transaction; callers that
        write anchors should do so after it commits.
        """
        if self.readonly:
            raise StoreError("store was opened read-only")
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def __enter__(self) -> "EventStore":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def add_observer(self, observer: AppendObserver) -> None:
        self._observers.append(observer)

    def head(self, case_id: str) -> Event | None:
        row = self._db.execute(
            "SELECT body, hash, mac FROM events WHERE case_id = ? ORDER BY seq DESC LIMIT 1", (case_id,)
        ).fetchone()
        return None if row is None else Event.from_body(json.loads(row[0]), row[1], row[2])

    def append(
        self,
        case_id: str,
        type: str,
        actor: str,
        payload: dict[str, Any],
        *,
        record_time: int,
        event_time: int | None = None,
    ) -> Event:
        if self.readonly:
            raise StoreError("store was opened read-only")
        if not case_id or not type or not actor:
            raise StoreError("case_id, type and actor are required")
        event_time = record_time if event_time is None else event_time
        if event_time > record_time:
            raise StoreError("event_time cannot be later than record_time")
        head = self.head(case_id)
        if head is not None and record_time < head.record_time:
            raise StoreError("record_time must not decrease within a case")
        event = build_event(
            seq=0 if head is None else head.seq + 1,
            case_id=case_id,
            type=type,
            actor=actor,
            event_time=event_time,
            record_time=record_time,
            payload=payload,
            prev_hash=genesis_hash(case_id) if head is None else head.hash,
        )
        mac = self._mac(event.case_id, event.seq, event.hash) if self._mac else None
        body_text = event.canonical_body().decode("utf-8")
        self._db.execute(
            "INSERT INTO events (case_id, seq, body, hash, mac) VALUES (?, ?, ?, ?, ?)",
            (event.case_id, event.seq, body_text, event.hash, mac),
        )
        event = Event.from_body(event.body(), event.hash, mac)
        for observer in self._observers:
            observer.on_append(event)
        return event

    def raw_records(self, case_id: str) -> list[RawRecord]:
        rows = self._db.execute(
            "SELECT case_id, seq, body, hash, mac FROM events WHERE case_id = ? ORDER BY seq", (case_id,)
        ).fetchall()
        return [RawRecord(*row) for row in rows]

    def events_after(self, case_id: str, seq: int) -> list[Event]:
        """Events with ``seq`` greater than ``seq``, in order (incremental replay, v0.3)."""
        rows = self._db.execute(
            "SELECT body, hash, mac FROM events WHERE case_id = ? AND seq > ? ORDER BY seq", (case_id, seq)
        ).fetchall()
        return [Event.from_body(json.loads(b), h, m) for b, h, m in rows]

    def events(self, case_id: str) -> list[Event]:
        return [Event.from_body(json.loads(r.body), r.hash, r.mac) for r in self.raw_records(case_id)]

    def case_ids(self) -> list[str]:
        return [row[0] for row in self._db.execute("SELECT DISTINCT case_id FROM events ORDER BY case_id")]


def export_jsonl(events: Iterable[Event]) -> bytes:
    """One JCS line per record: the body plus its hash. Byte-stable for a given log."""
    from .canon import canonical_bytes

    lines = [canonical_bytes({**event.body(), "hash": event.hash}) for event in events]
    return b"".join(line + b"\n" for line in lines)
