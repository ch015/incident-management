"""Case state as a projection of the event log (DESIGN.md §3.1).

``apply(state, event)`` is the only way state changes, both while the engine
runs and when a log is replayed, so live state and replayed state cannot
drift apart.

The reducer is strict (IMPL-REVIEW I-M5). It re-checks every rule the engine
enforces and records each breach in ``violations`` as ``(seq, code)``
instead of raising, so one replay reports every problem. An event that breaks
a structural rule has no effect on state; a gate bypass is applied (it is
what the log says happened) and recorded. Codes:

``seq_out_of_order``, ``not_opened``, ``duplicate_case_opened``,
``event_after_close``, ``unknown_event_type``, ``malformed_payload``,
``unknown_step``, ``step_not_applicable``, ``step_already_resolved``,
``skip_without_approval``, ``invalid_transition``, ``gate_bypass_hard``,
``gate_bypass_soft`` (forward move past open critical steps without a
recorded confirmation, I-m9), ``open_critical_mismatch`` (the payload's list
of open critical steps differs from the recomputed one), and for evidence
(v0.2) ``evidence_duplicate``, ``unknown_evidence``, ``custody_mismatch``
(a transfer whose ``from`` is not the current custodian), and for the v0.3
workspace ``skip_request_mismatch`` (a skip that names a request which is
not the open request for that step by the same actor) and
``assign_resolved_step``, ``skip_withdrawn_by_other`` (only the requester may
withdraw a skip request, v0.3 review V3-m11).

``ReplayError`` is raised only for a wrong or missing playbook, which is a
caller error rather than a property of the log.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.event import Event
from ..playbook.model import Playbook, Step
from .phases import Phase, TransitionError, classify_transition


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
    violations: list[tuple[int, str]] = field(default_factory=list)
    ever_applicable: set[str] = field(default_factory=set)
    evidence: dict[str, dict[str, Any]] = field(default_factory=dict)  # id -> sha256, custodian, seq
    last_seq: int = -1
    # v0.3 workspace: per-step owner and open skip requests (step id -> {seq, actor, reason}).
    step_assignees: dict[str, str] = field(default_factory=dict)
    skip_requests: dict[str, dict[str, Any]] = field(default_factory=dict)

    @property
    def gate_violations(self) -> list[int]:
        return [seq for seq, code in self.violations if code.startswith("gate_bypass")]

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


KNOWN_TYPES = frozenset(
    {
        "case_opened",
        "assigned",
        "signal_received",
        "note_added",
        "observable_added",
        "fact_set",
        "step_completed",
        "step_skipped",
        "gate_warning",
        "gate_blocked",
        "phase_changed",
        "case_closed",
        "action_recorded",
        "manual_timeline_entry",
        "evidence_registered",
        "evidence_transferred",
        "step_assigned",
        "skip_requested",
        "skip_rejected",
        "skip_withdrawn",
    }
)


def same_person(a: str, b: str) -> bool:
    """Actor IDs are compared ignoring case and surrounding space (IMPL-REVIEW I-m8)."""
    return a.strip().casefold() == b.strip().casefold()


class _Violation(Exception):
    def __init__(self, code: str) -> None:
        self.code = code


def _check_forward(state: CaseState, playbook: Playbook | None, up_to: Phase, p: dict[str, Any], seq: int) -> None:
    unresolved = state.unresolved_critical(playbook, up_to)
    if unresolved and state.gate == "hard":
        state.violations.append((seq, "gate_bypass_hard"))
    elif unresolved and state.gate == "soft" and p.get("confirmed") is not True:
        state.violations.append((seq, "gate_bypass_soft"))
    elif list(p.get("open_critical", [])) != unresolved:
        state.violations.append((seq, "open_critical_mismatch"))


def _apply_step(state: CaseState, event: Event, playbook: Playbook | None, skipped: bool) -> None:
    p = event.payload
    step_id = p["step_id"]
    if skipped:
        reason, approver = p["reason"], p["approved_by"]
        if not isinstance(reason, str) or not isinstance(approver, str):
            raise TypeError("reason and approved_by must be strings")
    if playbook is None or not playbook.has_step(step_id):
        raise _Violation("unknown_step")
    if not state.in_scope(playbook.step(step_id)):
        raise _Violation("step_not_applicable")
    if state.resolved(step_id):
        raise _Violation("step_already_resolved")
    if skipped:
        if not reason.strip() or not approver.strip() or same_person(approver, event.actor):
            raise _Violation("skip_without_approval")
        request_seq = p.get("request_seq")
        if request_seq is not None:
            pending = state.skip_requests.get(step_id)
            if pending is None or pending["seq"] != request_seq or not same_person(pending["actor"], event.actor):
                raise _Violation("skip_request_mismatch")
        state.skip_requests.pop(step_id, None)
        state.skipped[step_id] = {"reason": reason, "approved_by": approver, "seq": event.seq}
    else:
        state.skip_requests.pop(step_id, None)
        state.completed[step_id] = event.seq


def apply(state: CaseState, event: Event, playbook: Playbook | None) -> CaseState:
    seq = event.seq
    if seq != state.last_seq + 1:
        state.violations.append((seq, "seq_out_of_order"))
    state.last_seq = max(state.last_seq, seq)
    try:
        _apply(state, event, playbook)
    except _Violation as v:
        state.violations.append((seq, v.code))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        if isinstance(exc, ReplayError):
            raise
        state.violations.append((seq, "malformed_payload"))
    return state


def _apply(state: CaseState, event: Event, playbook: Playbook | None) -> None:
    p = event.payload
    t = event.type
    if t not in KNOWN_TYPES:
        raise _Violation("unknown_event_type")
    if t == "case_opened":
        if state.opened or event.seq != 0:
            raise _Violation("duplicate_case_opened")
        gate = p.get("gate", "none")
        if gate not in ("none", "soft", "hard"):
            raise ValueError("unknown gate mode")
        state.opened = True
        state.title = p.get("title", "")
        state.gate = gate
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
        return
    if not state.opened:
        raise _Violation("not_opened")
    if state.closed:
        raise _Violation("event_after_close")
    if t == "assigned":
        state.assignee = str(p["assignee"])
    elif t == "fact_set":
        name, value = p["name"], p["value"]
        if not isinstance(name, str) or not isinstance(value, (str, int, bool)):
            raise TypeError("fact name/value")
        state.facts[name] = value
        state.note_applicable(playbook)
    elif t == "step_completed":
        _apply_step(state, event, playbook, skipped=False)
    elif t == "step_skipped":
        _apply_step(state, event, playbook, skipped=True)
    elif t == "gate_warning":
        state.gate_warnings += 1
    elif t == "gate_blocked":
        state.gate_blocks += 1
    elif t == "phase_changed":
        source, target = Phase(p["from"]), Phase(p["to"])
        if source != state.phase:
            raise _Violation("invalid_transition")
        try:
            direction = classify_transition(source, target)
        except TransitionError:
            raise _Violation("invalid_transition") from None
        if direction == "backward":
            state.regressions += 1
        else:
            _check_forward(state, playbook, source, p, event.seq)
        state.phase = target
    elif t in ("action_recorded", "manual_timeline_entry"):
        if not isinstance(p["text"], str) or not p["text"].strip():
            raise ValueError("text")
    elif t == "evidence_registered":
        eid, digest = p["evidence_id"], p["sha256"]
        if not isinstance(eid, str) or not isinstance(digest, str) or len(digest) != 64:
            raise ValueError("evidence payload")
        if eid in state.evidence:
            raise _Violation("evidence_duplicate")
        state.evidence[eid] = {"sha256": digest, "custodian": p["custodian"], "seq": event.seq}
    elif t == "evidence_transferred":
        item = state.evidence.get(p["evidence_id"])
        if item is None:
            raise _Violation("unknown_evidence")
        if not same_person(p["from"], item["custodian"]):
            raise _Violation("custody_mismatch")
        item["custodian"] = str(p["to"])
    elif t == "step_assigned":
        step_id, assignee = p["step_id"], p["assignee"]
        if not isinstance(step_id, str) or not isinstance(assignee, str) or not assignee.strip():
            raise ValueError("step_assigned payload")
        if playbook is None or not playbook.has_step(step_id):
            raise _Violation("unknown_step")
        if state.resolved(step_id):
            raise _Violation("assign_resolved_step")
        state.step_assignees[step_id] = assignee
    elif t == "skip_requested":
        step_id, reason = p["step_id"], p["reason"]
        if not isinstance(step_id, str) or not isinstance(reason, str) or not reason.strip():
            raise ValueError("skip_requested payload")
        if playbook is None or not playbook.has_step(step_id):
            raise _Violation("unknown_step")
        if state.resolved(step_id):
            raise _Violation("step_already_resolved")
        state.skip_requests[step_id] = {"seq": event.seq, "actor": event.actor, "reason": reason}
    elif t == "skip_rejected":
        step_id = p["step_id"]
        pending = state.skip_requests.get(step_id)
        if pending is None or pending["seq"] != p["request_seq"]:
            raise _Violation("skip_request_mismatch")
        if same_person(event.actor, pending["actor"]):
            raise _Violation("skip_without_approval")
        del state.skip_requests[step_id]
    elif t == "skip_withdrawn":
        step_id = p["step_id"]
        pending = state.skip_requests.get(step_id)
        if pending is None or pending["seq"] != p["request_seq"]:
            raise _Violation("skip_request_mismatch")
        if not same_person(event.actor, pending["actor"]):
            raise _Violation("skip_withdrawn_by_other")
        del state.skip_requests[step_id]
    elif t == "case_closed":
        if state.phase != Phase.POST_INCIDENT:
            raise _Violation("invalid_transition")
        _check_forward(state, playbook, Phase.POST_INCIDENT, p, event.seq)
        state.closed = True


def replay(case_id: str, events: list[Event], playbook: Playbook | None = None) -> CaseState:
    state = CaseState(case_id=case_id)
    for event in events:
        apply(state, event, playbook)
    return state
