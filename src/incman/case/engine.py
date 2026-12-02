"""Case engine API (DESIGN.md §3.1, §8.2).

Every call appends one event; state is the projection in ``state.py``.

Gates on forward transitions and on closing the case look at the applicable
critical (weight 9) steps whose phase is at or before the current phase:

* ``none``: the move happens; open critical steps are recorded in the payload.
* ``soft``: without ``confirm=True`` the engine records ``gate_warning`` with
  the open steps and does not move. With ``confirm=True`` it moves and records
  the overridden steps.
* ``hard``: the engine records ``gate_blocked`` and does not move, whatever
  ``confirm`` says. The only ways forward are completing each step, or
  skipping it with a reason and an approver other than the actor. Skips count
  as omissions in scoring (DESIGN.md §6.2).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..core.clock import VirtualClock
from ..core.event import Event
from ..core.store import EventStore
from ..playbook.model import Playbook
from .phases import Phase, classify_transition
from .state import CaseState, ReplayError, apply, replay, same_person

GATE_MODES = ("none", "soft", "hard")


class CaseError(RuntimeError):
    pass


@dataclass(frozen=True)
class TransitionResult:
    allowed: bool
    phase: Phase
    unresolved: tuple[str, ...]
    event: Event


class CaseEngine:
    def __init__(
        self,
        store: EventStore,
        clock: VirtualClock,
        case_id: str,
        playbook: Playbook | None = None,
        *,
        state: CaseState | None = None,
    ) -> None:
        """``state`` (v0.3) lets a caller that keeps an up-to-date projection skip the replay."""
        self.store = store
        self.clock = clock
        self.case_id = case_id
        self.playbook = playbook
        if state is not None:
            self.state = state
            return
        try:
            self.state = replay(case_id, store.events(case_id), playbook)
        except ReplayError as exc:
            raise CaseError(str(exc)) from exc

    # -- creation -----------------------------------------------------------
    @classmethod
    def open(
        cls,
        store: EventStore,
        clock: VirtualClock,
        case_id: str,
        *,
        title: str,
        actor: str,
        playbook: Playbook | None = None,
        gate: str = "soft",
        event_time: int | None = None,
    ) -> "CaseEngine":
        if gate not in GATE_MODES:
            raise CaseError(f"gate must be one of {GATE_MODES}")
        if store.head(case_id) is not None:
            raise CaseError(f"case {case_id!r} already exists")
        engine = cls(store, clock, case_id, playbook)
        engine._emit(
            "case_opened",
            actor,
            {
                "title": title,
                "gate": gate,
                "playbook_id": playbook.id if playbook else None,
                "playbook_version": playbook.version if playbook else None,
                "playbook_sha256": playbook.sha256 if playbook else None,
                "phase": Phase.DETECTION.value,
            },
            event_time=event_time,
        )
        return engine

    # -- internals ------------------------------------------------------------
    def _emit(self, type_: str, actor: str, payload: dict[str, Any], *, event_time: int | None = None) -> Event:
        if self.state.closed:
            raise CaseError("case is closed")
        if type_ != "case_opened" and not self.state.opened:
            raise CaseError("case is not open")
        event = self.store.append(
            self.case_id, type_, actor, payload, record_time=self.clock.now(), event_time=event_time
        )
        apply(self.state, event, self.playbook)
        return event

    def _require_playbook(self) -> Playbook:
        if self.playbook is None:
            raise CaseError("this case has no playbook")
        return self.playbook

    def _require_open_step(self, step_id: str) -> None:
        step = self._require_playbook().step(step_id)
        if self.state.resolved(step_id):
            raise CaseError(f"step {step_id!r} is already completed or skipped")
        if not self.state.in_scope(step):
            raise CaseError(f"step {step_id!r} does not apply (condition {step.when})")

    # -- recording ------------------------------------------------------------
    def assign(self, assignee: str, *, actor: str) -> Event:
        return self._emit("assigned", actor, {"assignee": assignee})

    def ingest_signal(
        self, signal_id: str, *, source: str, summary: str, observed_at: int, actor: str = "scenario", alert: dict[str, Any] | None = None
    ) -> Event:
        """A signal; ``observed_at`` is its event time (world time). ``alert`` (v0.3) holds
        the normalised fields of an imported alert."""
        payload: dict[str, Any] = {"signal_id": signal_id, "source": source, "summary": summary, "alert": alert}
        return self._emit("signal_received", actor, payload, event_time=observed_at)

    def add_note(self, text: str, *, actor: str, event_time: int | None = None) -> Event:
        """A note; ``event_time`` may be earlier than now for after-the-fact entries."""
        return self._emit("note_added", actor, {"text": text}, event_time=event_time)

    def add_observable(self, kind: str, value: str, *, actor: str) -> Event:
        return self._emit("observable_added", actor, {"kind": kind, "value": value})

    def set_fact(self, name: str, value: str | int | bool, *, actor: str) -> Event:
        if isinstance(value, float):
            raise CaseError("fact values must be str, int or bool")
        return self._emit("fact_set", actor, {"name": name, "value": value})

    # -- free-text actions and manual timeline (v0.2, DESIGN.md §6.2, §6.3) -----
    def record_action(self, text: str, *, actor: str) -> Event:
        """A free-text action report, used by the narrative and checklist conditions.

        These conditions show no step IDs, so which required step an action
        satisfies is decided later by the scorer's matchers (DESIGN.md §6.2).
        """
        if not text.strip():
            raise CaseError("an action needs text")
        return self._emit("action_recorded", actor, {"text": text})

    def add_manual_timeline_entry(self, text: str, *, actor: str, event_time: int, ref: str | None = None) -> Event:
        """An entry the responder writes into a hand-kept timeline (manual conditions).

        ``event_time`` is the time the responder claims; it may be wrong. ``ref``
        is an optional structured pointer the simulated responder uses; people
        and LLM responders write text only and are matched by keywords.
        """
        if not text.strip():
            raise CaseError("a timeline entry needs text")
        return self._emit("manual_timeline_entry", actor, {"text": text, "ref": ref}, event_time=event_time)

    # -- evidence and custody (v0.2, DESIGN.md §5.5, §6.4) ---------------------
    def register_evidence(
        self,
        evidence_id: str,
        *,
        sha256: str,
        size: int,
        actor: str,
        description: str = "",
        event_time: int | None = None,
        filename: str | None = None,
    ) -> Event:
        if evidence_id in self.state.evidence:
            raise CaseError(f"evidence {evidence_id!r} is already registered")
        if len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
            raise CaseError("sha256 must be 64 lowercase hex characters")
        return self._emit(
            "evidence_registered",
            actor,
            {
                "evidence_id": evidence_id,
                "sha256": sha256,
                "size": size,
                "custodian": actor,
                "description": description,
                "filename": filename,
            },
            event_time=event_time,
        )

    def transfer_evidence(self, evidence_id: str, *, to: str, actor: str, reason: str) -> Event:
        item = self.state.evidence.get(evidence_id)
        if item is None:
            raise CaseError(f"evidence {evidence_id!r} is not registered")
        if not to.strip() or same_person(to, item["custodian"]):
            raise CaseError("a transfer needs a new custodian")
        return self._emit(
            "evidence_transferred", actor, {"evidence_id": evidence_id, "from": item["custodian"], "to": to, "reason": reason}
        )

    # -- playbook steps ---------------------------------------------------------
    def complete_step(self, step_id: str, *, actor: str, note: str | None = None) -> Event:
        self._require_open_step(step_id)
        step = self._require_playbook().step(step_id)
        pending = [a for a in step.after if not self.state.resolved(a)]
        return self._emit(
            "step_completed",
            actor,
            {
                "step_id": step_id,
                "step_phase": step.phase.value,
                "case_phase": self.state.phase.value,
                "weight": step.weight,
                "pending_predecessors": pending,
                "note": note,
            },
        )

    def skip_step(self, step_id: str, *, actor: str, reason: str, approved_by: str, request_seq: int | None = None) -> Event:
        """Skip a step. ``request_seq`` (v0.3) ties the skip to an open ``skip_requested``
        by ``actor``; the workspace writes this event when the approver approves."""
        self._require_open_step(step_id)
        if not reason.strip():
            raise CaseError("a skip needs a reason")
        if not approved_by.strip() or same_person(approved_by, actor):
            raise CaseError("a skip needs an approver other than the actor")
        if request_seq is not None:
            pending = self.state.skip_requests.get(step_id)
            if pending is None or pending["seq"] != request_seq or not same_person(pending["actor"], actor):
                raise CaseError(f"no open skip request {request_seq} by {actor} for step {step_id!r}")
        step = self._require_playbook().step(step_id)
        return self._emit(
            "step_skipped",
            actor,
            {
                "step_id": step_id,
                "step_phase": step.phase.value,
                "weight": step.weight,
                "reason": reason,
                "approved_by": approved_by,
                "request_seq": request_seq,
            },
        )

    # -- workspace additions (v0.3) ----------------------------------------------
    def assign_step(self, step_id: str, assignee: str, *, actor: str) -> Event:
        self._require_playbook().step(step_id)
        if self.state.resolved(step_id):
            raise CaseError(f"step {step_id!r} is already completed or skipped")
        if not assignee.strip():
            raise CaseError("an assignment needs an assignee")
        return self._emit("step_assigned", actor, {"step_id": step_id, "assignee": assignee})

    def request_skip(self, step_id: str, *, actor: str, reason: str) -> Event:
        self._require_open_step(step_id)
        if not reason.strip():
            raise CaseError("a skip request needs a reason")
        if step_id in self.state.skip_requests:
            raise CaseError(f"step {step_id!r} already has an open skip request")
        return self._emit("skip_requested", actor, {"step_id": step_id, "reason": reason})

    def withdraw_skip(self, step_id: str, *, actor: str) -> Event:
        """The requester takes back an open skip request (e.g. no second lead to approve it)."""
        pending = self.state.skip_requests.get(step_id)
        if pending is None:
            raise CaseError(f"step {step_id!r} has no open skip request")
        if not same_person(actor, pending["actor"]):
            raise CaseError("only the requester can withdraw a skip request")
        return self._emit("skip_withdrawn", actor, {"step_id": step_id, "request_seq": pending["seq"]})

    def reject_skip(self, step_id: str, *, actor: str, reason: str) -> Event:
        pending = self.state.skip_requests.get(step_id)
        if pending is None:
            raise CaseError(f"step {step_id!r} has no open skip request")
        if same_person(actor, pending["actor"]):
            raise CaseError("the requester cannot decide their own skip request")
        return self._emit("skip_rejected", actor, {"step_id": step_id, "request_seq": pending["seq"], "reason": reason})

    # -- gates and transitions ------------------------------------------------
    def _gate(self, up_to: Phase, actor: str, confirm: bool, payload: dict[str, Any]) -> tuple[bool, tuple[str, ...], Event | None]:
        unresolved = tuple(self.state.unresolved_critical(self.playbook, up_to))
        gate = self.state.gate
        if not unresolved or gate == "none":
            return True, unresolved, None
        if gate == "soft" and confirm:
            return True, unresolved, None
        kind = "gate_blocked" if gate == "hard" else "gate_warning"
        return False, unresolved, self._emit(kind, actor, {**payload, "gate": gate, "unresolved": list(unresolved)})

    def request_transition(self, target: Phase | str, *, actor: str, confirm: bool = False) -> TransitionResult:
        target = Phase(target)
        current = self.state.phase
        direction = classify_transition(current, target)
        base = {"from": current.value, "to": target.value}
        if direction == "backward":
            event = self._emit("phase_changed", actor, {**base, "direction": "backward"})
            return TransitionResult(True, target, (), event)
        allowed, unresolved, blocked_event = self._gate(current, actor, confirm, base)
        if not allowed:
            assert blocked_event is not None
            return TransitionResult(False, current, unresolved, blocked_event)
        event = self._emit(
            "phase_changed",
            actor,
            {**base, "direction": "forward", "gate": self.state.gate, "open_critical": list(unresolved), "confirmed": bool(unresolved) and confirm},
        )
        return TransitionResult(True, target, unresolved, event)

    def close(self, *, actor: str, confirm: bool = False, summary: str = "") -> TransitionResult:
        current = self.state.phase
        if current != Phase.POST_INCIDENT:
            raise CaseError("a case can only be closed from post_incident")
        allowed, unresolved, blocked_event = self._gate(current, actor, confirm, {"from": current.value, "to": "closed"})
        if not allowed:
            assert blocked_event is not None
            return TransitionResult(False, current, unresolved, blocked_event)
        event = self._emit(
            "case_closed",
            actor,
            {"summary": summary, "gate": self.state.gate, "open_critical": list(unresolved), "confirmed": bool(unresolved) and confirm},
        )
        return TransitionResult(True, current, unresolved, event)
