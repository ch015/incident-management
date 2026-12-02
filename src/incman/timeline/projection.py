"""Timeline projection (DESIGN.md §3.1, §8.2).

Every event becomes exactly one entry. Entries are ordered by
``(event_time, seq)``, so after-the-fact notes and delayed signals land where
they happened, while ``record_time`` and the lag show when they were written
down. The summary timeline keeps the entry types a post-incident review needs
(DESIGN.md §6.3); its exact membership is a v0.1 choice to revisit in v0.2.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime

from ..core.canon import canonical_bytes
from ..core.event import Event

SUMMARY_TYPES = frozenset(
    {
        "case_opened",
        "signal_received",
        "fact_set",
        "step_completed",
        "step_skipped",
        "gate_warning",
        "gate_blocked",
        "phase_changed",
        "case_closed",
        "action_recorded",
        "evidence_registered",
        "evidence_transferred",
    }
)


@dataclass(frozen=True)
class TimelineEntry:
    seq: int
    event_time: int
    record_time: int
    lag_ms: int
    type: str
    actor: str
    summary: str


def describe(event: Event) -> str:
    p = event.payload
    match event.type:
        case "case_opened":
            pb = f", playbook {p['playbook_id']}" if p.get("playbook_id") else ""
            return f"case opened: {p.get('title', '')} (gate {p.get('gate')}{pb})"
        case "assigned":
            return f"assigned to {p['assignee']}"
        case "signal_received":
            return f"signal {p['signal_id']} from {p['source']}: {p['summary']}"
        case "note_added":
            return f"note: {p['text']}"
        case "observable_added":
            return f"observable {p['kind']}: {p['value']}"
        case "fact_set":
            return f"fact {p['name']} = {json.dumps(p['value'])}"
        case "step_completed":
            late = f" (before {', '.join(p['pending_predecessors'])})" if p.get("pending_predecessors") else ""
            return f"step completed: {p['step_id']} [w{p['weight']}]{late}"
        case "step_skipped":
            return f"step skipped: {p['step_id']} [w{p['weight']}] reason: {p['reason']}; approved by {p['approved_by']}"
        case "gate_warning" | "gate_blocked":
            verb = "warned" if event.type == "gate_warning" else "blocked"
            return f"{p['gate']} gate {verb} {p['from']} -> {p['to']}: open {', '.join(p['unresolved'])}"
        case "phase_changed":
            extra = ""
            if p.get("open_critical"):
                extra = f" (open critical: {', '.join(p['open_critical'])}{'; confirmed' if p.get('confirmed') else ''})"
            return f"phase {p['from']} -> {p['to']}{extra}"
        case "action_recorded":
            return f"action: {p['text']}"
        case "manual_timeline_entry":
            return f"manual timeline: {p['text']}"
        case "evidence_registered":
            return f"evidence {p['evidence_id']} registered by {p['custodian']} sha256 {p['sha256'][:16]}..."
        case "evidence_transferred":
            return f"evidence {p['evidence_id']} custody {p['from']} -> {p['to']}"
        case "step_assigned":
            return f"step {p['step_id']} assigned to {p['assignee']}"
        case "skip_requested":
            return f"skip requested for {p['step_id']}: {p['reason']}"
        case "skip_withdrawn":
            return f"skip request for {p['step_id']} withdrawn"
        case "skip_rejected":
            return f"skip request for {p['step_id']} rejected: {p.get('reason', '')}"
        case "case_closed":
            return f"case closed{': ' + p['summary'] if p.get('summary') else ''}"
        case _:
            return event.type


def project(events: Iterable[Event]) -> list[TimelineEntry]:
    entries = [
        TimelineEntry(
            seq=e.seq,
            event_time=e.event_time,
            record_time=e.record_time,
            lag_ms=e.record_time - e.event_time,
            type=e.type,
            actor=e.actor,
            summary=describe(e),
        )
        for e in events
    ]
    entries.sort(key=lambda x: (x.event_time, x.seq))
    return entries


def summary(entries: Iterable[TimelineEntry]) -> list[TimelineEntry]:
    return [e for e in entries if e.type in SUMMARY_TYPES]


def to_json_bytes(entries: Iterable[TimelineEntry]) -> bytes:
    return canonical_bytes([asdict(e) for e in entries]) + b"\n"


def iso(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _lag(ms: int) -> str:
    if ms == 0:
        return ""
    minutes, rem = divmod(ms // 1000, 60)
    return f"+{minutes}m{rem:02d}s" if minutes else f"+{rem}s"


def to_markdown(entries: Iterable[TimelineEntry], title: str = "Timeline") -> str:
    lines = [f"# {title}", "", "| event time (UTC) | recorded later by | seq | actor | entry |", "|---|---|---|---|---|"]
    for e in entries:
        text = e.summary.replace("|", "\\|")
        lines.append(f"| {iso(e.event_time)} | {_lag(e.lag_ms)} | {e.seq} | {e.actor} | {text} |")
    return "\n".join(lines) + "\n"
