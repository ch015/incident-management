"""Case state as a projection of the event log (DESIGN.md §3.1).

``apply(state, event)`` is the only way state changes, both while the engine
runs and when a log is replayed, so live state and replayed state cannot
drift apart. During replay the reducer also re-checks the gate rule and
records ``gate_violations`` for any forward move that a hard gate should have
refused (for example a hand-written event).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.event import Event
from ..playbook.model import Playbook, Step
from .phases import Phase


@dataclass
class CaseState:
    case_id: str
    title: str = ""
    gate: str = "none"
    playbook_id: str | None = None
    playbook_sha256: str | None = None
    phase: Phase = Phase.DETECTION
    opened: bool = False
    closed: bool = False
    assignee: str | None = None
    facts: dict[str, Any] = field(default_factory=dict)
    completed: dict[str, int] = field(default_factory=dict)  # step id -> seq
    skipped: dict[str, dict[str, Any]] = field(default_factory=dict)
    regressions: int = 0
    gate_warnings: int = 0
    gate_blocks: int = 0
    gate_violations: list[int] = field(default_factory=list)
    ever_applicable: set[str] = field(default_factory=set)
    last_seq: int = -1

    def resolved(self, step_id: str) -> bool:
        return step_id in self.completed or step_id in self.skipped

    def in_scope(self, step: Step) -> bool:
        """Unconditional steps always; conditional steps once their condition has held.

        The rule is monotonic: setting a fact back does not take a step out of
        the gate (IMPL-REVIEW I-M4). A step that no longer applies is resolved
        by skipping it with a reason and an approver.
        """
        return step.when is None or step.id in self.ever_applicable

    def unresolved_critical(self, playbook: Playbook | None, up_to: Phase) -> list[str]:
        if playbook is None:
            return []
        return [
            s.id
            for s in playbook.steps
            if s.critical and s.phase.index <= up_to.index and self.in_scope(s) and not self.resolved(s.id)
        ]

    def note_applicable(self, playbook: Playbook | None) -> None:
        if playbook is not None:
            self.ever_applicable.update(s.id for s in playbook.steps if s.when is not None and s.applicable(self.facts))


class ReplayError(ValueError):
    pass


def apply(state: CaseState, event: Event, playbook: Playbook | None) -> CaseState:
    p = event.payload
    t = event.type
    if event.seq != state.last_seq + 1:
        raise ReplayError(f"expected seq {state.last_seq + 1}, got {event.seq}")
    state.last_seq = event.seq
    if t == "case_opened":
        state.opened = True
        state.title = p.get("title", "")
        state.gate = p.get("gate", "none")
        state.playbook_id = p.get("playbook_id")
        state.playbook_sha256 = p.get("playbook_sha256")
        if state.playbook_sha256 is not None and playbook is None:
            raise ReplayError(
                f"case was opened with playbook {state.playbook_id} (sha256 {state.playbook_sha256}); "
                "replaying or reopening it needs that playbook"
            )
        if playbook is not None and state.playbook_sha256 not in (None, playbook.sha256):
            raise ReplayError("playbook does not match the one recorded at case_opened")
        state.note_applicable(playbook)
    elif t == "assigned":
        state.assignee = p["assignee"]
    elif t == "fact_set":
        state.facts[p["name"]] = p["value"]
        state.note_applicable(playbook)
    elif t == "step_completed":
        state.completed[p["step_id"]] = event.seq
    elif t == "step_skipped":
        state.skipped[p["step_id"]] = {"reason": p["reason"], "approved_by": p["approved_by"], "seq": event.seq}
    elif t == "gate_warning":
        state.gate_warnings += 1
    elif t == "gate_blocked":
        state.gate_blocks += 1
    elif t == "phase_changed":
        source, target = Phase(p["from"]), Phase(p["to"])
        if source != state.phase:
            raise ReplayError(f"phase_changed from {source.value} but case is in {state.phase.value}")
        if target.index < source.index:
            state.regressions += 1
        elif state.gate == "hard" and state.unresolved_critical(playbook, source):
            state.gate_violations.append(event.seq)
        state.phase = target
    elif t == "case_closed":
        if state.gate == "hard" and state.unresolved_critical(playbook, Phase.POST_INCIDENT):
            state.gate_violations.append(event.seq)
        state.closed = True
    return state


def replay(case_id: str, events: list[Event], playbook: Playbook | None = None) -> CaseState:
    state = CaseState(case_id=case_id)
    for event in events:
        apply(state, event, playbook)
    return state
