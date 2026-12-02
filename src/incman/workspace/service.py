"""Workspace service: the user path on top of the research engine (v0.3, DESIGN.md §8.6).

Layout of a workspace directory::

    incman-workspace.json    config and users (token hashes only)
    cases.sqlite             append-only event store for every case, plus
                             derived tables ws_cases / ws_alerts (rebuildable)
    anchors/anchors.jsonl    H anchors (copy them off the machine; see SECURITY.md)
    keys/mac.key             HMAC key for method M (0600)
    evidence/<sha256>        content-addressed evidence bytes (0440)
    playbooks/*.yaml         playbooks you can edit
    playbooks/.used/<sha>.yaml  exact bytes of every playbook a case was opened with

Every change goes through ``_mutate``: take SQLite's write lock
(``BEGIN IMMEDIATE``), bring the cached case projection up to date with any
events other processes appended, run the engine call, update the derived
index, commit, then write H anchors (interval anchors and one for the new
head). The event log stays the only source of truth: reports and
verification replay it; the index only serves lists.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from importlib.resources import files
from pathlib import Path
from typing import Any

from ..case.engine import CaseEngine, CaseError
from ..case.phases import PHASES, Phase
from ..case.state import CaseState, apply, replay
from ..core.anchor import AnchorRecord, HmacSigner, parse_hex_key
from ..core.canon import canonical_bytes
from ..core.clock import VirtualClock
from ..core.event import Event
from ..core.store import EventStore
from ..core.verify import Finding, VerifyReport, verify_records
from ..evidence.store import EvidenceStore
from ..playbook.model import Playbook, PlaybookError, parse_playbook_bytes
from .config import (
    CONFIG_NAME,
    ROLES,
    ConfigError,
    User,
    WorkspaceConfig,
    config_lock,
    new_token,
    read_config,
    role_at_least,
    token_hash,
    validate_user_id,
    write_config,
)

SEVERITIES = ("low", "medium", "high", "critical")
_INDEX_SCHEMA = """
CREATE TABLE IF NOT EXISTS ws_cases (
    case_id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT, status TEXT NOT NULL,
    phase TEXT NOT NULL, gate TEXT NOT NULL, playbook_id TEXT, assignee TEXT,
    opened_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, closed_at INTEGER,
    events INTEGER NOT NULL, alerts INTEGER NOT NULL DEFAULT 0, open_critical INTEGER NOT NULL DEFAULT 0,
    pending_skips INTEGER NOT NULL DEFAULT 0, anchored_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ws_cases_status ON ws_cases(status, updated_at);
CREATE TABLE IF NOT EXISTS ws_alerts (fingerprint TEXT PRIMARY KEY, case_id TEXT NOT NULL, seq INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS ws_alerts_case ON ws_alerts(case_id);
"""
_EVIDENCE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CASE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class WorkspaceError(RuntimeError):
    """A refused or impossible operation; the message is meant for the user."""


class PermissionDenied(WorkspaceError):
    pass


class GateRefused(WorkspaceError):
    """A gate stopped a phase change or close. The warning/block was recorded."""

    def __init__(self, message: str, unresolved: tuple[str, ...]) -> None:
        super().__init__(message)
        self.unresolved = unresolved


def wall_ms() -> int:
    return time.time_ns() // 1_000_000


def bundled_playbook_dir() -> Path:
    return Path(str(files("incman") / "playbooks"))


@dataclass
class _Cached:
    state: CaseState
    playbook: Playbook | None
    last_record_time: int
    opened_at: int


@dataclass
class CaseView:
    case_id: str
    state: CaseState
    playbook: Playbook | None
    events: list[Event]
    opened_at: int
    updated_at: int

    @property
    def severity(self) -> str | None:
        value = self.state.facts.get("severity")
        return value if isinstance(value, str) else None

    @property
    def status(self) -> str:
        return "closed" if self.state.closed else "open"

    def alerts(self) -> list[Event]:
        return [e for e in self.events if e.type == "signal_received"]

    def step_rows(self) -> list[dict[str, Any]]:
        """One row per playbook step with its status, owner and who resolved it."""
        if self.playbook is None:
            return []
        by_seq = {e.seq: e for e in self.events}
        rows = []
        for step in self.playbook.steps:
            row: dict[str, Any] = {
                "id": step.id, "name": step.name, "phase": step.phase.value, "weight": step.weight,
                "critical": step.critical, "after": list(step.after), "guidance": list(step.guidance),
                "description": step.description, "when": None if step.when is None else f"{step.when.fact} = {step.when.equals}",
                "applies": self.state.in_scope(step), "assignee": self.state.step_assignees.get(step.id),
                "status": "open", "by": None, "at": None, "reason": None, "approved_by": None,
                "skip_request": None,
            }
            if step.id in self.state.completed:
                ev = by_seq[self.state.completed[step.id]]
                row.update(status="done", by=ev.actor, at=ev.record_time, reason=ev.payload.get("note"))
            elif step.id in self.state.skipped:
                info = self.state.skipped[step.id]
                ev = by_seq[info["seq"]]
                row.update(status="skipped", by=ev.actor, at=ev.record_time, reason=info["reason"], approved_by=info["approved_by"])
            elif not row["applies"]:
                row["status"] = "n/a"
            pending = self.state.skip_requests.get(step.id)
            if pending:
                row["skip_request"] = dict(pending)
            rows.append(row)
        return rows


@dataclass
class ImportResult:
    records: int
    imported: int
    duplicates: int
    filtered: int
    errors: list[tuple[int, str]]
    cases: dict[str, int] = field(default_factory=dict)  # case id -> alerts added
    opened: list[str] = field(default_factory=list)
    evidence_sha256: str = ""
    formats: dict[str, int] = field(default_factory=dict)
    duplicates_in_file: int = 0  # same record more than once in this file
    already_imported: int = 0  # imported into this workspace before
    unknown_level: int = 0  # level missing or not mappable; kept even with min_level


class Workspace:
    def __init__(self, root: str | Path, *, clock: Callable[[], int] | None = None, shared: bool = False) -> None:
        self.root = Path(root).resolve()
        self.config = read_config(self.root)
        self._clock = clock or wall_ms
        self._lock = threading.RLock()
        self._cache: dict[str, _Cached] = {}
        self._txn: dict[str, Any] | None = None
        self._pb_cache: dict[tuple[str, int, int], Playbook] = {}
        key = self._load_key()
        self.signer = HmacSigner(key) if key is not None else None
        self.store = EventStore(self.root / "cases.sqlite", mac=self.signer, shared=shared)
        self.store.connection.executescript(_INDEX_SCHEMA)
        self.evidence = EvidenceStore(self.root / "evidence")
        self.anchor_path = self._resolve(self.config.anchor_path)
        self.anchor_path.parent.mkdir(parents=True, exist_ok=True)

    # -- set-up ---------------------------------------------------------------------------
    @classmethod
    def init(
        cls,
        root: str | Path,
        *,
        name: str,
        lead_id: str,
        lead_name: str,
        mac_key: bool = True,
        case_prefix: str = "IR",
        default_gate: str = "soft",
        clock: Callable[[], int] | None = None,
    ) -> tuple["Workspace", str]:
        root = Path(root)
        if (root / CONFIG_NAME).exists():
            raise WorkspaceError(f"{root} is already a workspace")
        if root.exists() and any(root.iterdir()):
            raise WorkspaceError(f"{root} exists and is not empty; choose a new directory")
        validate_user_id(lead_id)
        root.mkdir(parents=True, exist_ok=True)
        os.chmod(root, 0o700)
        for sub in ("anchors", "evidence", "playbooks/.used", "keys"):
            (root / sub).mkdir(parents=True, exist_ok=True)
        os.chmod(root / "keys", 0o700)
        if mac_key:
            key_path = root / "keys" / "mac.key"
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(secrets.token_hex(32) + "\n")
        for src in sorted(bundled_playbook_dir().glob("*.yaml")):
            shutil.copyfile(src, root / "playbooks" / src.name)
        token = new_token()
        cfg = WorkspaceConfig(
            name=name, created_at=(clock or wall_ms)(), case_prefix=case_prefix, default_gate=default_gate,
            mac_key_path="keys/mac.key" if mac_key else None,
            users=[User(lead_id, lead_name, "lead", token_hash(token))],
        )
        write_config(root, cfg)
        return cls(root, clock=clock), token

    def close(self) -> None:
        self.store.close()

    def __enter__(self) -> "Workspace":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _resolve(self, rel: str) -> Path:
        p = Path(rel)
        return p if p.is_absolute() else self.root / p

    def _load_key(self) -> bytes | None:
        if not self.config.mac_key_path:
            return None
        path = self._resolve(self.config.mac_key_path)
        if not path.is_file():
            raise WorkspaceError(f"HMAC key {path} is missing (restore it, or set mac_key_path to null to run without method M)")
        return parse_hex_key(path.read_text(encoding="utf-8"))

    def now(self) -> int:
        return self._clock()

    # -- users ------------------------------------------------------------------------------------
    def require(self, actor: str, role: str) -> User:
        try:
            user = self.config.user(actor)
        except ConfigError as exc:
            raise PermissionDenied(str(exc)) from None
        if user.disabled:
            raise PermissionDenied(f"user {actor} is disabled")
        if not role_at_least(user.role, role):
            raise PermissionDenied(f"{actor} has role {user.role}; this needs {role}")
        return user

    def _update_config(self, change: Callable[[WorkspaceConfig], Any]) -> Any:
        with config_lock(self.root):
            cfg = read_config(self.root)
            result = change(cfg)
            write_config(self.root, cfg)
            self.config = cfg
            return result

    def add_user(self, user_id: str, *, name: str, role: str, actor: str) -> str:
        self.require(actor, "lead")
        validate_user_id(user_id)
        if role not in ROLES:
            raise WorkspaceError(f"role must be one of {ROLES}")
        token = new_token()

        def change(cfg: WorkspaceConfig) -> None:
            if any(u.id == user_id for u in cfg.users):
                raise WorkspaceError(f"user {user_id} exists")
            cfg.users.append(User(user_id, name or user_id, role, token_hash(token)))

        self._update_config(change)
        return token

    def rotate_token(self, user_id: str, *, actor: str) -> str:
        if actor != user_id:
            self.require(actor, "lead")
        token = new_token()
        self._update_config(lambda cfg: setattr(cfg.user(user_id), "token_sha256", token_hash(token)))
        return token

    def set_user(self, user_id: str, *, actor: str, role: str | None = None, disabled: bool | None = None) -> None:
        self.require(actor, "lead")
        if role is not None and role not in ROLES:
            raise WorkspaceError(f"role must be one of {ROLES}")

        def change(cfg: WorkspaceConfig) -> None:
            user = cfg.user(user_id)
            if role is not None:
                user.role = role
            if disabled is not None:
                user.disabled = disabled
            if not any(u.role == "lead" and not u.disabled for u in cfg.users):
                raise WorkspaceError("the workspace must keep at least one active lead")

        self._update_config(change)

    def reload_config(self) -> None:
        self.config = read_config(self.root)

    # -- playbooks -------------------------------------------------------------------------------
    def playbooks(self) -> dict[str, tuple[Path, Playbook]]:
        """Playbook id -> (file, parsed); workspace files override bundled ones with the same id.

        Parsed playbooks are cached by (path, mtime, size), so listing them per
        web request does not re-read YAML.
        """
        found: dict[str, tuple[Path, Playbook]] = {}
        for directory in (bundled_playbook_dir(), self.root / "playbooks"):
            for path in sorted(directory.glob("*.yaml")):
                st = path.stat()
                key = (str(path), st.st_mtime_ns, st.st_size)
                pb = self._pb_cache.get(key)
                if pb is None:
                    try:
                        pb = parse_playbook_bytes(path.read_bytes(), str(path))
                    except PlaybookError:
                        continue
                    self._pb_cache[key] = pb
                found[pb.id] = (path, pb)
        return found

    def playbook_files(self) -> dict[str, Path]:
        return {pid: path for pid, (path, _) in self.playbooks().items()}

    def load_playbook(self, ref: str, *, allow_path: bool = False) -> tuple[Playbook, bytes]:
        """``ref`` is a playbook id from the workspace or bundle.

        Only with ``allow_path`` (the CLI, whose user can read files anyway) may it
        be a path to a YAML file. The web UI passes ids only, and its error names
        neither the path nor anything read from it (review V3-M1).
        """
        files_ = self.playbook_files()
        if ref in files_:
            path = files_[ref]
        elif allow_path and Path(ref).suffix in (".yaml", ".yml") and Path(ref).is_file():
            path = Path(ref)
        else:
            shown = f" {ref!r}" if allow_path else ""
            raise WorkspaceError(f"unknown playbook{shown}; available ids: {', '.join(sorted(files_))}")
        source = path.read_bytes()
        try:
            return parse_playbook_bytes(source, str(path)), source
        except PlaybookError as exc:
            if allow_path:
                raise
            raise WorkspaceError(f"playbook {ref} in the workspace is not valid; check it with: incman playbook validate") from exc

    def _snapshot_playbook(self, pb: Playbook, source: bytes) -> None:
        target = self.root / "playbooks" / ".used" / f"{pb.sha256}.yaml"
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(source)
            tmp.replace(target)

    def used_playbook(self, sha256: str) -> Playbook:
        path = self.root / "playbooks" / ".used" / f"{sha256}.yaml"
        if not path.is_file():
            raise WorkspaceError(f"the playbook snapshot {path} is missing; the case cannot be replayed without it")
        return parse_playbook_bytes(path.read_bytes(), str(path))

    def used_playbook_path(self, sha256: str) -> Path:
        return self.root / "playbooks" / ".used" / f"{sha256}.yaml"

    # -- projection cache ---------------------------------------------------------------------------
    def _cached(self, case_id: str) -> _Cached:
        """Up-to-date projection of a case; call with ``self._lock`` held."""
        entry = self._cache.get(case_id)
        if entry is None:
            events = self.store.events(case_id)
            if not events:
                raise WorkspaceError(f"no case {case_id!r}")
            opened = events[0]
            sha = opened.payload.get("playbook_sha256") if opened.type == "case_opened" else None
            pb = self.used_playbook(sha) if sha else None
            state = replay(case_id, events, pb)
            entry = _Cached(state, pb, events[-1].record_time, opened.record_time)
            self._cache[case_id] = entry
            return entry
        for event in self.store.events_after(case_id, entry.state.last_seq):
            apply(entry.state, event, entry.playbook)
            entry.last_record_time = event.record_time
        return entry

    def _clock_for(self, case_id: str, last_record_time: int) -> VirtualClock:
        row = self.store.connection.execute("SELECT anchored_at FROM ws_cases WHERE case_id = ?", (case_id,)).fetchone()
        floor = max(last_record_time, row[0] if row else 0)
        return VirtualClock(max(self.now(), floor))

    @contextmanager
    def _atomic(self) -> Iterator[dict[str, Any]]:
        """One SQLite write transaction; nested calls join the outer one (review V3-M3).

        Anchors of every case touched are written once, just before COMMIT, so a
        rolled-back batch (e.g. a failed multi-case import) leaves neither
        records nor anchors behind. Call with ``self._lock`` held.
        """
        if self._txn is not None:
            yield self._txn
            return
        txn: dict[str, Any] = {"anchors": {}, "touched": set()}
        self._txn = txn
        try:
            with self.store.transaction():
                yield txn
                for head in txn["anchors"].values():
                    self._write_anchor(head)
        except BaseException:
            for case_id in txn["touched"]:
                self._cache.pop(case_id, None)
            raise
        finally:
            self._txn = None

    def _mutate(self, case_id: str, actor: str, role: str, fn: Callable[[CaseEngine], Any]) -> Any:
        self.require(actor, role)
        with self._lock:
            try:
                with self._atomic() as txn:
                    txn["touched"].add(case_id)
                    entry = self._cached(case_id)
                    before = entry.state.last_seq
                    engine = CaseEngine(self.store, self._clock_for(case_id, entry.last_record_time), case_id, entry.playbook, state=entry.state)
                    result = fn(engine)
                    new = self.store.events_after(case_id, before)
                    if new:
                        entry.last_record_time = new[-1].record_time
                        self._index(case_id, entry, alerts_added=sum(1 for e in new if e.type == "signal_received"))
                        self._anchor(case_id, new)
            except BaseException:
                self._cache.pop(case_id, None)
                raise
            return result

    def _anchor(self, case_id: str, new: list[Event]) -> None:
        """Note the new head; ``_atomic`` anchors it inside the write transaction, just before COMMIT.

        Holding SQLite's write lock keeps anchor lines of one case in log order
        across processes (CLI and web server). If the COMMIT then failed, the
        anchor would name a record that does not exist and the verifier would
        report ``anchor_beyond_log``: a false alarm, never a silent miss.

        Only the head is anchored: an interval anchor for a record in the middle of
        one operation would be written after the whole operation, so its
        ``anchored_at`` would be later than the records that follow it and the
        verifier's time bound (DESIGN.md §5.5 ④) would fire. One head anchor per
        operation covers every record anyway.
        """
        if not new:
            return
        assert self._txn is not None, "anchors are written only inside _atomic"
        self._txn["anchors"][case_id] = new[-1]
        self._txn["touched"].add(case_id)

    def _write_anchor(self, head: Event) -> None:
        case_id = head.case_id
        anchored = max(self.now(), head.record_time)  # never earlier than the record, even if the wall clock stepped back
        line = {"case_id": head.case_id, "seq": head.seq, "count": head.seq + 1, "hash": head.hash,
                "record_time": head.record_time, "anchored_at": anchored}
        with self.anchor_path.open("ab") as fh:
            fh.write(canonical_bytes(line) + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        self.store.connection.execute("UPDATE ws_cases SET anchored_at = MAX(anchored_at, ?) WHERE case_id = ?", (anchored, case_id))

    def _index(self, case_id: str, entry: _Cached, *, alerts_added: int = 0) -> None:
        s = entry.state
        sev = s.facts.get("severity")
        open_critical = len(s.unresolved_critical(entry.playbook, Phase.POST_INCIDENT)) if entry.playbook else 0
        self.store.connection.execute(
            """INSERT INTO ws_cases (case_id, title, severity, status, phase, gate, playbook_id, assignee, opened_at,
                   updated_at, closed_at, events, alerts, open_critical, pending_skips)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(case_id) DO UPDATE SET title=excluded.title, severity=excluded.severity, status=excluded.status,
                   phase=excluded.phase, gate=excluded.gate, playbook_id=excluded.playbook_id, assignee=excluded.assignee,
                   updated_at=excluded.updated_at, closed_at=excluded.closed_at, events=excluded.events,
                   alerts=ws_cases.alerts + ?, open_critical=excluded.open_critical, pending_skips=excluded.pending_skips""",
            (
                case_id, s.title, sev if isinstance(sev, str) else None, "closed" if s.closed else "open", s.phase.value, s.gate,
                s.playbook_id, s.assignee, entry.opened_at, entry.last_record_time,
                entry.last_record_time if s.closed else None, s.last_seq + 1, alerts_added, open_critical,
                len(s.skip_requests), alerts_added,
            ),
        )

    def reindex(self) -> int:
        """Rebuild the derived tables from the event log."""
        with self._lock:
            self._cache.clear()
            with self.store.transaction():
                db = self.store.connection
                anchored = dict(db.execute("SELECT case_id, anchored_at FROM ws_cases").fetchall())
                db.execute("DELETE FROM ws_cases")
                db.execute("DELETE FROM ws_alerts")
                for case_id in self.store.case_ids():
                    entry = self._cached(case_id)
                    events = self.store.events(case_id)
                    for e in events:
                        fp = (e.payload.get("alert") or {}).get("fingerprint") if e.type == "signal_received" else None
                        if fp:
                            db.execute("INSERT OR IGNORE INTO ws_alerts VALUES (?, ?, ?)", (fp, case_id, e.seq))
                    alerts = sum(1 for e in events if e.type == "signal_received")
                    self._index(case_id, entry, alerts_added=0)
                    db.execute("UPDATE ws_cases SET alerts = ?, anchored_at = ? WHERE case_id = ?", (alerts, anchored.get(case_id, 0), case_id))
            return len(self.store.case_ids())

    # -- reading ---------------------------------------------------------------------------------------
    def case_ids(self) -> list[str]:
        return self.store.case_ids()

    def list_cases(self, *, status: str = "open", query: str = "", limit: int = 500, offset: int = 0) -> list[dict[str, Any]]:
        sql = "SELECT * FROM ws_cases"
        args: list[Any] = []
        where = []
        if status in ("open", "closed"):
            where.append("status = ?")
            args.append(status)
        if query:
            where.append("(title LIKE ? OR case_id LIKE ? OR assignee LIKE ?)")
            args += [f"%{query}%"] * 3
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY updated_at DESC, case_id LIMIT ? OFFSET ?"
        args += [limit, offset]
        with self._lock:
            cur = self.store.connection.execute(sql, args)
            names = [d[0] for d in cur.description]
            return [dict(zip(names, row)) for row in cur.fetchall()]

    def count_cases(self) -> dict[str, int]:
        with self._lock:
            rows = self.store.connection.execute("SELECT status, COUNT(*) FROM ws_cases GROUP BY status").fetchall()
        return {k: v for k, v in rows}

    def view(self, case_id: str) -> CaseView:
        with self._lock:
            entry = self._cached(case_id)
            events = self.store.events(case_id)
        state = replay(case_id, events, entry.playbook)
        return CaseView(case_id, state, entry.playbook, events, events[0].record_time, events[-1].record_time)

    # -- cases -------------------------------------------------------------------------------------------
    def _next_case_id(self) -> str:
        year = time.gmtime(self.now() / 1000).tm_year
        key = f"ws_next_case_{year}"
        db = self.store.connection
        row = db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        n = int(row[0]) if row else 1
        while True:
            case_id = f"{self.config.case_prefix}-{year}-{n:04d}"
            if db.execute("SELECT 1 FROM events WHERE case_id = ? LIMIT 1", (case_id,)).fetchone() is None:
                break
            n += 1
        db.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (key, str(n + 1)))
        return case_id

    def open_case(
        self,
        *,
        title: str,
        actor: str,
        playbook: str | None = None,
        severity: str | None = None,
        gate: str | None = None,
        description: str = "",
        case_id: str | None = None,
        event_time: int | None = None,
        allow_path: bool = False,
    ) -> str:
        self.require(actor, "responder")
        title = title.strip()
        if not title:
            raise WorkspaceError("a case needs a title")
        if severity is not None and severity not in SEVERITIES:
            raise WorkspaceError(f"severity must be one of {SEVERITIES}")
        gate = gate or self.config.default_gate
        pb, source = self.load_playbook(playbook, allow_path=allow_path) if playbook else (None, b"")
        if case_id is not None and not _CASE_ID.match(case_id):
            raise WorkspaceError("case id must be 1-64 characters of letters, digits, . _ -")
        with self._lock:
            def body() -> tuple[str, list[Event]]:
                cid = case_id or self._next_case_id()
                if self.store.head(cid) is not None:
                    raise WorkspaceError(f"case {cid} exists")
                if pb is not None:
                    self._snapshot_playbook(pb, source)
                clock = VirtualClock(self.now())
                engine = CaseEngine.open(self.store, clock, cid, title=title, actor=actor, playbook=pb, gate=gate,
                                         event_time=None if event_time is None else min(event_time, clock.now()))
                if severity:
                    engine.set_fact("severity", severity, actor=actor)
                if description.strip():
                    engine.add_note(description.strip(), actor=actor)
                engine.assign(actor, actor=actor)
                events = self.store.events(cid)
                entry = _Cached(engine.state, pb, events[-1].record_time, events[0].record_time)
                self._txn["touched"].add(cid)
                self._cache[cid] = entry
                self._index(cid, entry)
                self._anchor(cid, events)
                return cid, events

            with self._atomic():
                cid, events = body()
            return cid

    def assign_case(self, case_id: str, assignee: str, *, actor: str) -> Event:
        self.require(assignee, "responder")
        return self._mutate(case_id, actor, "responder", lambda e: e.assign(assignee, actor=actor))

    def complete_step(self, case_id: str, step_id: str, *, actor: str, note: str | None = None) -> Event:
        return self._mutate(case_id, actor, "responder", lambda e: e.complete_step(step_id, actor=actor, note=note or None))

    def assign_step(self, case_id: str, step_id: str, assignee: str, *, actor: str) -> Event:
        self.require(assignee, "responder")
        return self._mutate(case_id, actor, "responder", lambda e: e.assign_step(step_id, assignee, actor=actor))

    def request_skip(self, case_id: str, step_id: str, *, actor: str, reason: str) -> Event:
        return self._mutate(case_id, actor, "responder", lambda e: e.request_skip(step_id, actor=actor, reason=reason))

    def approve_skip(self, case_id: str, step_id: str, *, actor: str) -> Event:
        """A lead approves an open skip request; the step_skipped event names the requester as actor."""

        def fn(engine: CaseEngine) -> Event:
            pending = engine.state.skip_requests.get(step_id)
            if pending is None:
                raise WorkspaceError(f"step {step_id} has no open skip request")
            return engine.skip_step(step_id, actor=pending["actor"], reason=pending["reason"], approved_by=actor, request_seq=pending["seq"])

        return self._mutate(case_id, actor, "lead", fn)

    def withdraw_skip(self, case_id: str, step_id: str, *, actor: str) -> Event:
        return self._mutate(case_id, actor, "responder", lambda e: e.withdraw_skip(step_id, actor=actor))

    def reject_skip(self, case_id: str, step_id: str, *, actor: str, reason: str) -> Event:
        return self._mutate(case_id, actor, "lead", lambda e: e.reject_skip(step_id, actor=actor, reason=reason))

    def move_phase(self, case_id: str, target: str, *, actor: str, confirm: bool = False) -> Event:
        try:
            phase = Phase(target)
        except ValueError:
            raise WorkspaceError(f"phase must be one of {[p.value for p in PHASES]}") from None

        def fn(engine: CaseEngine) -> Any:
            return engine.request_transition(phase, actor=actor, confirm=confirm)

        result = self._mutate(case_id, actor, "responder", fn)
        if not result.allowed:
            kind = "blocked (hard gate: complete the steps or get a skip approved)" if result.event.type == "gate_blocked" else "needs confirmation (soft gate)"
            raise GateRefused(f"move to {phase.value} {kind}; open critical steps: {', '.join(result.unresolved)}", result.unresolved)
        return result.event

    def next_phase(self, case_id: str) -> str | None:
        state = self.view_state(case_id)
        if state.phase.index + 1 < len(PHASES):
            return PHASES[state.phase.index + 1].value
        return None

    def view_state(self, case_id: str) -> CaseState:
        with self._lock:
            return self._cached(case_id).state

    def close_case(self, case_id: str, *, actor: str, summary: str, confirm: bool = False) -> Event:
        result = self._mutate(case_id, actor, "lead", lambda e: e.close(actor=actor, confirm=confirm, summary=summary))
        if not result.allowed:
            raise GateRefused(f"close refused by the {self.view_state(case_id).gate} gate; open critical steps: {', '.join(result.unresolved)}", result.unresolved)
        return result.event

    def add_note(self, case_id: str, text: str, *, actor: str, event_time: int | None = None) -> Event:
        if not text.strip():
            raise WorkspaceError("a note needs text")

        def fn(engine: CaseEngine) -> Event:
            when = event_time
            if when is not None and when > engine.clock.now():
                raise WorkspaceError("a note cannot be dated in the future")
            return engine.add_note(text.strip(), actor=actor, event_time=when)

        return self._mutate(case_id, actor, "responder", fn)

    def add_observable(self, case_id: str, kind: str, value: str, *, actor: str) -> Event:
        if not kind.strip() or not value.strip():
            raise WorkspaceError("an observable needs a kind and a value")
        return self._mutate(case_id, actor, "responder", lambda e: e.add_observable(kind.strip(), value.strip(), actor=actor))

    def set_fact(self, case_id: str, name: str, value: str | int | bool, *, actor: str) -> Event:
        if name == "severity" and value not in SEVERITIES:
            raise WorkspaceError(f"severity must be one of {SEVERITIES}")
        if not re.match(r"^[a-z][a-z0-9_]{0,63}$", name):
            raise WorkspaceError("fact names are lower_case_with_underscores")
        return self._mutate(case_id, actor, "responder", lambda e: e.set_fact(name, value, actor=actor))

    # -- evidence ------------------------------------------------------------------------------------------
    def add_evidence(
        self, case_id: str, path: str | Path, *, actor: str, description: str = "", evidence_id: str | None = None, filename: str | None = None
    ) -> Event:
        self.require(actor, "responder")
        source = Path(path)
        if not source.is_file():
            raise WorkspaceError(f"{source} is not a file")
        item = self.evidence.put_file(source)

        def fn(engine: CaseEngine) -> Event:
            eid = evidence_id or f"E{len(engine.state.evidence) + 1:03d}"
            if not _EVIDENCE_ID.match(eid):
                raise WorkspaceError("evidence id must be 1-64 characters of letters, digits, . _ -")
            return engine.register_evidence(eid, sha256=item.sha256, size=item.size, actor=actor, description=description,
                                            filename=filename or source.name)

        return self._mutate(case_id, actor, "responder", fn)

    def transfer_evidence(self, case_id: str, evidence_id: str, *, to: str, actor: str, reason: str) -> Event:
        return self._mutate(case_id, actor, "responder", lambda e: e.transfer_evidence(evidence_id, to=to, actor=actor, reason=reason))

    def evidence_path(self, case_id: str, evidence_id: str) -> tuple[Path, dict[str, Any]]:
        state = self.view_state(case_id)
        item = state.evidence.get(evidence_id)
        if item is None:
            raise WorkspaceError(f"no evidence {evidence_id} in {case_id}")
        return self.evidence.path(item["sha256"]), item

    # -- alerts ----------------------------------------------------------------------------------------------
    def import_alerts(
        self,
        path: str | Path,
        *,
        actor: str,
        case_id: str | None = None,
        group_by: str = "none",
        playbook: str | None = None,
        title: str | None = None,
        min_level: str | None = None,
        fmt: str = "auto",
        mapping: dict[str, str] | None = None,
        strict: bool = False,
        dry_run: bool = False,
        gate: str | None = None,
        max_cases: int = 50,
        level_scale: str | None = None,
        allow_path: bool = False,
    ) -> ImportResult:
        """Parse an alert file and add each new alert as ``signal_received``.

        ``case_id`` attaches everything to that case. Otherwise ``group_by``
        (``none``, ``host``, ``rule`` or ``host+rule``) decides how many new
        cases are opened, at most ``max_cases``. The input file itself is
        registered as evidence in every case that receives alerts from it, and
        each alert records its line and the SHA-256 of its raw record.
        """
        from ..alerts.parse import LEVELS, AlertError, parse_file

        self.require(actor, "responder")
        src = Path(path)
        if not src.is_file():
            raise WorkspaceError(f"{src} is not a file")
        try:
            parsed = parse_file(src, fmt=fmt, mapping=mapping, strict=strict, level_scale=level_scale)
        except AlertError as exc:
            raise WorkspaceError(str(exc)) from exc
        alerts = parsed.alerts
        filtered = 0
        unknown = sum(1 for a in alerts if a.level_rank < 0)
        if min_level:
            if min_level not in LEVELS:
                raise WorkspaceError(f"min level must be one of {LEVELS}")
            floor = LEVELS.index(min_level)
            # alerts whose level is unknown are kept (and counted), never silently dropped (review V3-m2)
            kept = [a for a in alerts if a.level_rank >= floor or a.level_rank < 0]
            filtered = len(alerts) - len(kept)
            alerts = kept
        with self._lock:
            known = set()
            fps = [a.fingerprint for a in alerts]
            db = self.store.connection
            for i in range(0, len(fps), 500):
                chunk = fps[i : i + 500]
                known.update(r[0] for r in db.execute(f"SELECT fingerprint FROM ws_alerts WHERE fingerprint IN ({','.join('?' * len(chunk))})", chunk))
            fresh, seen = [], set()
            in_file = already = 0
            for a in alerts:
                if a.fingerprint in seen:
                    in_file += 1  # the same record twice in this file
                elif a.fingerprint in known:
                    already += 1  # imported before
                    seen.add(a.fingerprint)
                else:
                    fresh.append(a)
                    seen.add(a.fingerprint)
            result = ImportResult(parsed.records, 0, in_file + already, filtered, parsed.errors, formats=parsed.formats,
                                  duplicates_in_file=in_file, already_imported=already, unknown_level=unknown)
            groups: dict[str, list[Any]] = {}
            if case_id:
                groups[case_id] = fresh
            else:
                for a in fresh:
                    key = {"none": "", "host": a.host or "(no host)", "rule": a.title, "host+rule": f"{a.host or '(no host)'} / {a.title}"}.get(group_by)
                    if key is None:
                        raise WorkspaceError("group by must be none, host, rule or host+rule")
                    groups.setdefault(key, []).append(a)
                if len(groups) > max_cases:
                    raise WorkspaceError(f"grouping by {group_by} would open {len(groups)} cases (limit {max_cases}); use --max-cases or a coarser --group-by")
            if dry_run or not fresh:
                result.cases = {k or "(new case)": len(v) for k, v in groups.items()} if fresh else {}
                return result
            pb_ref = None
            if playbook and not case_id:
                self.load_playbook(playbook, allow_path=allow_path)  # fail before writing anything
                pb_ref = playbook
            item = self.evidence.put_file(src)
            result.evidence_sha256 = item.sha256
            # One transaction for every group: an error in any group leaves no case,
            # alert or anchor behind, so exit code 2 really means nothing was written.
            with self._atomic():
                for key, group in groups.items():
                    if case_id:
                        target = case_id
                    else:
                        top = max(group, key=lambda a: a.level_rank)
                        sev = {"critical": "critical", "high": "high", "medium": "medium"}.get(top.level, "low")
                        # no alert count in the title: it would go stale as alerts are added (review N3)
                        name = (f"{title}: {key}" if key else title) if title else (key or f"Alerts from {src.name}")
                        first_time = min((a.time_ms for a in group if a.time_ms is not None), default=None)
                        target = self.open_case(title=name[:200], actor=actor, playbook=pb_ref, severity=sev, gate=gate,
                                                event_time=first_time, allow_path=allow_path)
                        result.opened.append(target)
                    self._import_into(target, group, item, src.name, actor)
                    result.cases[target] = len(group)
                    result.imported += len(group)
            return result

    def _import_into(self, case_id: str, alerts: list[Any], item: Any, filename: str, actor: str) -> None:
        def fn(engine: CaseEngine) -> None:
            already = next((eid for eid, ev in engine.state.evidence.items() if ev["sha256"] == item.sha256), None)
            eid = already or f"E{len(engine.state.evidence) + 1:03d}"
            if already is None:
                engine.register_evidence(eid, sha256=item.sha256, size=item.size, actor=actor,
                                         description="alert input file (imported)", filename=filename)
            db = self.store.connection
            now = engine.clock.now()
            for a in sorted(alerts, key=lambda x: (x.time_ms or now, x.line)):
                payload_alert = {**a.to_payload(), "fingerprint": a.fingerprint, "input_evidence": eid}
                when = now if a.time_ms is None else min(a.time_ms, now)
                if a.time_ms is not None and a.time_ms > now:
                    payload_alert["time_clamped"] = True
                ev = engine.ingest_signal("A-" + a.fingerprint[:16], source=a.format, summary=_alert_summary(a),
                                          observed_at=when, actor=actor, alert=payload_alert)
                db.execute("INSERT OR IGNORE INTO ws_alerts VALUES (?, ?, ?)", (a.fingerprint, case_id, ev.seq))

        self._mutate(case_id, actor, "responder", fn)

    # -- verification -------------------------------------------------------------------------------------------
    def read_anchor_lines(self, case_id: str | None = None) -> dict[str, list[AnchorRecord]]:
        """Anchor lines grouped by case, read from disk on every call (never cached, so a
        rewritten anchor file is always seen). With ``case_id`` only lines that mention it
        are parsed, which keeps single-case checks fast in a large workspace."""
        out: dict[str, list[AnchorRecord]] = {}
        if not self.anchor_path.exists():
            return out
        with self.anchor_path.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                if not line.strip() or (case_id is not None and case_id not in line):
                    continue
                try:
                    d = json.loads(line)
                    rec = AnchorRecord(d["case_id"], d["seq"], d["count"], d["hash"], d["record_time"], lineno, d.get("anchored_at"))
                except (ValueError, KeyError, TypeError) as exc:
                    raise WorkspaceError(f"{self.anchor_path}:{lineno}: malformed anchor line") from exc
                if case_id is None or rec.case_id == case_id:
                    out.setdefault(rec.case_id, []).append(rec)
        return out

    def verify_case(
        self, case_id: str, *, check_evidence: bool = True, anchors: list[AnchorRecord] | None = None
    ) -> tuple[VerifyReport, str]:
        with self._lock:
            records = self.store.raw_records(case_id)
        if not records:
            raise WorkspaceError(f"no case {case_id!r}")
        if anchors is None:
            anchors = self.read_anchor_lines(case_id).get(case_id, [])
        report = verify_records(case_id, records, anchors=anchors, signer=self.signer, evidence=self.evidence if check_evidence else None)
        note = "replay skipped: malformed records"
        if not any(f.code in ("malformed", "not_canonical") for f in report.findings):
            view = self.view(case_id)
            for seq, code in view.state.violations:
                report.findings.append(Finding(f"replay:{code}", seq, "engine rule broken in the recorded log"))
            report.findings.sort(key=lambda f: (f.seq if f.seq is not None else -1, f.code))
            note = "replay: OK" if not view.state.violations else f"replay: {len(view.state.violations)} violation(s)"
        return report, note

    def verify_all(self, *, check_evidence: bool = True) -> list[tuple[str, VerifyReport, str]]:
        anchors = self.read_anchor_lines()  # one pass over the anchor file for every case
        return [(cid, *self.verify_case(cid, check_evidence=check_evidence, anchors=anchors.get(cid, []))) for cid in self.case_ids()]


def _alert_summary(a: Any) -> str:
    where = f" on {a.host}" if a.host else ""
    who = f" user {a.user}" if a.user else ""
    return f"[{a.level}] {a.title}{where}{who}"


def parse_fact_value(text: str) -> str | int | bool:
    low = text.strip().lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if re.fullmatch(r"-?\d{1,15}", text.strip()):
        return int(text)
    return text

