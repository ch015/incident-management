"""T2 rule-based responder model and single-run driver (DESIGN.md §7.1).

What the model is: a team that works through the playbook phase by phase on
the virtual clock. Every parameter is the same in every condition (§7.1: no
parameter depends on the format). Random draws are keyed by (variant seed,
repetition, step), so all conditions of one variant and repetition see the
same forgotten steps, durations and delays (common random numbers; paired
comparison, §6.7).

Mechanisms, the only sources of differences between conditions:

* Gate (soft/hard): before a phase change the engine lists open critical
  steps; the team completes each with probability ``p_heed``. Hard gates
  require completion or a skip approved by a second person; the lead approves
  with probability ``p_skip_approved`` (default 1.0, i.e. always) and a refused
  skip means the step is done.
* Graph (structured conditions): independent steps run in parallel on
  ``team_size`` workers; list formats run in list order on one worker.
* Timeline: in manual conditions the team writes a hand-kept timeline with
  dropped entries, write delays, rounded times and occasional record-time-as-
  event-time errors; in automatic conditions the engine projection is used.
* Recording: ID conditions complete steps by ID; free-text conditions report
  actions as text, which the scorer maps to steps with keyword matchers.

What the model is not: evidence about people or LLMs. A forgotten step is a
draw with probability ``p_forget``, identical across formats, so any omission
difference between gated and ungated conditions is the gate mechanism acting
on an assumed forgetting rate, not a behavioural effect (H1 is T3a/T3b only).
"""

from __future__ import annotations

import calendar
import math
from dataclasses import asdict, dataclass, field, fields
from typing import Any

from ..case.engine import CaseEngine
from ..case.phases import Phase
from ..core.clock import MINUTE, VirtualClock
from ..core.event import Event
from ..core.seeds import component_rng
from ..core.store import EventStore
from ..evidence.store import sha256_bytes, synthetic_evidence
from ..playbook.model import Playbook, Step
from ..playbook.render import ordered_steps

START_MS = calendar.timegm((2026, 3, 2, 9, 0, 0)) * 1000
RESPONDER = "responder-1"
APPROVER = "lead-1"
SCENARIO = "scenario"

CONDITIONS: dict[str, dict[str, Any]] = {
    "B0": {"format": "narrative", "gate": "none", "timeline": "manual"},
    "B1": {"format": "checklist", "gate": "none", "timeline": "manual"},
    "C1-soft": {"format": "structured", "gate": "soft", "timeline": "manual"},
    "C1-hard": {"format": "structured", "gate": "hard", "timeline": "manual"},
    "C2": {"format": "checklist", "gate": "none", "timeline": "auto"},
    "C3-soft": {"format": "structured", "gate": "soft", "timeline": "auto"},
}


def uses_ids(condition: str) -> bool:
    return CONDITIONS[condition]["format"] == "structured"


@dataclass(frozen=True)
class T2Params:
    """All values are assumptions (🎯) to sweep, not estimates. Times in minutes."""

    ack_median: float = 10.0
    ack_sigma: float = 0.5
    step_median: dict[str, float] = field(
        default_factory=lambda: {"detection": 10.0, "triage": 20.0, "containment": 25.0, "eradication": 30.0, "recovery": 40.0, "post_incident": 60.0}
    )
    step_sigma: float = 0.6
    report_lag_median: float = 2.0
    report_lag_sigma: float = 0.8
    handoff_median: float = 5.0
    handoff_sigma: float = 0.5
    approver_median: float = 20.0
    approver_sigma: float = 0.7
    p_forget: float = 0.10
    p_heed: float = 0.9
    p_skip_approved: float = 1.0  # hard gate: probability the lead approves a skip (review V-m13)
    team_size: int = 2
    log_drop: float = 0.2
    log_delay_median: float = 20.0
    log_delay_sigma: float = 1.0
    log_round_after: float = 30.0
    log_round_to: float = 15.0
    p_time_semantics: float = 0.1

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "T2Params":
        data = dict(data or {})
        names = {f.name for f in fields(cls)}
        unknown = set(data) - names
        if unknown:
            raise ValueError(f"unknown T2 parameters: {sorted(unknown)}")
        base = cls()
        if "step_median" in data:
            data["step_median"] = {**base.step_median, **data["step_median"]}
        return cls(**{**asdict(base), **data})


class _Timeout(Exception):
    pass


def _lognormal_ms(rng, median_min: float, sigma: float) -> int:
    return max(1000, int(round(rng.lognormvariate(math.log(median_min), sigma) * MINUTE)))


@dataclass
class RunRecord:
    run_id: str
    variant_id: str
    condition: str
    rep: int
    events: list[Event]
    trace: dict[str, Any]


class _Run:
    def __init__(self, variant: dict[str, Any], condition: str, rep: int, params: T2Params, playbook: Playbook) -> None:
        self.v = variant
        self.cond = CONDITIONS[condition]
        self.condition = condition
        self.ids = uses_ids(condition)
        self.manual = self.cond["timeline"] == "manual"
        self.params = params
        self.pb = playbook
        self.key = f"{variant['seed']}/{rep}"
        self.deadline = START_MS + variant["t_max_ms"]
        self.clock = VirtualClock(START_MS)
        self.store = EventStore(":memory:")
        self.engine: CaseEngine | None = None
        self.facts: dict[str, Any] = {}
        self.decided: set[str] = set()
        self.forgotten: set[str] = set()
        self.signals = sorted((s for s in variant["signals"] if not s["dropped"]), key=lambda s: (s["arrival_ms"], s["id"]))
        self.logs: list[tuple[int, int, str, str, int]] = []  # write time, order, ref, text, claimed time
        self.trace: dict[str, Any] = {"steps": {}, "phases": {}, "signals": {}, "t_a": START_MS, "ended_by": None, "forgotten": []}
        self.evidence_steps = {e["step"]: e for e in variant["evidence"]}
        self.case_id = f"{variant['id'].replace('/', '-')}-{condition}-k{rep}"

    def rng(self, name: str):
        return component_rng(self.key, name)

    # -- time and queued inputs ---------------------------------------------
    def advance_to(self, t: int) -> None:
        while True:
            nxt_sig = START_MS + self.signals[0]["arrival_ms"] if self.signals else None
            nxt_log = self.logs[0][0] if self.logs else None
            candidates = [x for x in (nxt_sig, nxt_log) if x is not None and x <= t]
            if not candidates:
                break
            when = min(candidates)
            if when > self.deadline:
                break
            if nxt_sig is not None and nxt_sig == when:
                self._deliver(self.signals.pop(0))
            else:
                self._write_log(self.logs.pop(0))
        if t > self.deadline:
            self.clock.advance_to(max(self.clock.now(), self.deadline))
            raise _Timeout
        self.clock.advance_to(max(self.clock.now(), t))

    def _deliver(self, s: dict[str, Any]) -> None:
        arrival = START_MS + s["arrival_ms"]
        self.clock.advance_to(max(self.clock.now(), arrival))
        observed = START_MS + s["observed_ms"]
        assert self.engine is not None
        self.engine.ingest_signal(s["id"], source=s["source"], summary=s["text"], observed_at=observed, actor=SCENARIO)
        self.trace["signals"][s["id"]] = observed
        for name, value in sorted(s["reveals"].items()):
            if self.facts.get(name) != value:
                self.facts[name] = value
                self.engine.set_fact(name, value, actor=RESPONDER)
        self._queue_log(f"signal:{s['id']}", f"{s['source']}: {s['text']}", observed, f"log/signal/{s['id']}")

    def _queue_log(self, ref: str, text: str, true_time: int, key: str) -> None:
        if not self.manual:
            return
        p = self.params
        r = self.rng(key)
        if r.random() < p.log_drop:
            return
        delay = _lognormal_ms(r, p.log_delay_median, p.log_delay_sigma)
        write = max(true_time, self.clock.now()) + delay
        claimed = true_time
        if delay > p.log_round_after * MINUTE:
            step = int(p.log_round_to * MINUTE)
            claimed = (true_time // step) * step
        if r.random() < p.p_time_semantics:
            claimed = write
        self.logs.append((write, len(self.logs), ref, text, min(claimed, write)))
        self.logs.sort()

    def _write_log(self, item: tuple[int, int, str, str, int]) -> None:
        write, _, ref, text, claimed = item
        self.clock.advance_to(max(self.clock.now(), write))
        assert self.engine is not None
        self.engine.add_manual_timeline_entry(text, actor=RESPONDER, event_time=min(claimed, self.clock.now()), ref=ref)

    # -- responder actions ----------------------------------------------------
    def _applicable(self, s: Step) -> bool:
        return s.when is None or (s.when.fact in self.facts and self.facts[s.when.fact] == s.when.equals)

    def _duration(self, s: Step) -> int:
        return _lognormal_ms(self.rng(f"dur/{s.id}"), self.params.step_median[s.phase.value], self.params.step_sigma)

    def _report_lag(self, s: Step) -> int:
        return _lognormal_ms(self.rng(f"lag/{s.id}"), self.params.report_lag_median, self.params.report_lag_sigma)

    def _complete(self, s: Step, finished: int) -> None:
        assert self.engine is not None
        if self.ids:
            self.engine.complete_step(s.id, actor=RESPONDER)
        else:
            self.engine.record_action(s.name, actor=RESPONDER)
        self.trace["steps"][s.id] = finished
        ev = self.evidence_steps.get(s.id)
        if ev is not None and ev["id"] not in self.engine.state.evidence:
            data = synthetic_evidence(self.key, ev["id"], 1024)
            self.engine.register_evidence(ev["id"], sha256=sha256_bytes(data), size=len(data), actor=RESPONDER, description=ev["text"])
        self._queue_log(f"step:{s.id}", f"{s.name} — done", finished, f"log/step/{s.id}")

    def _run_steps(self, steps: list[Step]) -> None:
        """Schedule, then report completions in time order."""
        now = self.clock.now()
        finish: dict[str, int] = {sid: t for sid, t in self.trace["steps"].items()}
        plan: list[tuple[int, int, Step, int]] = []
        if CONDITIONS[self.condition]["format"] == "structured":
            workers = [now] * max(1, self.params.team_size)
            for s in steps:
                ready = max([now] + [finish[a] for a in s.after if a in finish])
                w = min(range(len(workers)), key=lambda i: (max(workers[i], ready), i))
                start = max(workers[w], ready)
                end = start + self._duration(s)
                workers[w] = end
                finish[s.id] = end
                plan.append((end + self._report_lag(s), len(plan), s, end))
        else:
            t = now
            for s in steps:
                t += self._duration(s)
                finish[s.id] = t
                plan.append((t + self._report_lag(s), len(plan), s, t))
        for report, _, s, end in sorted(plan):
            self.advance_to(report)
            self._complete(s, end)

    def work_phase(self, phase: Phase) -> None:
        while True:
            fresh = [s for s in ordered_steps(self.pb) if s.phase.index <= phase.index and s.id not in self.decided and self._applicable(s)]
            if not fresh:
                return
            todo = []
            for s in fresh:
                self.decided.add(s.id)
                if self.rng(f"forget/{s.id}").random() < self.params.p_forget:
                    self.forgotten.add(s.id)
                    self.trace["forgotten"].append(s.id)
                else:
                    todo.append(s)
            self._run_steps(todo)

    def _resolve_gate(self, unresolved: tuple[str, ...]) -> None:
        assert self.engine is not None
        gate = self.engine.state.gate
        heeded = []
        for sid in unresolved:
            if self.rng(f"heed/{sid}").random() < self.params.p_heed:
                heeded.append(self.pb.step(sid))
            elif gate == "hard":
                self.advance_to(self.clock.now() + _lognormal_ms(self.rng(f"approve/{sid}"), self.params.approver_median, self.params.approver_sigma))
                if self.rng(f"approve-ok/{sid}").random() < self.params.p_skip_approved:
                    self.engine.skip_step(sid, actor=RESPONDER, reason="team judged the step not feasible now", approved_by=APPROVER)
                else:
                    self.engine.add_note(f"skip of {sid} refused by {APPROVER}; step will be done", actor=APPROVER)
                    heeded.append(self.pb.step(sid))
        self._run_steps(heeded)

    def transition(self, target: Phase) -> None:
        assert self.engine is not None
        self.advance_to(self.clock.now() + _lognormal_ms(self.rng(f"handoff/{target.value}"), self.params.handoff_median, self.params.handoff_sigma))
        res = self.engine.request_transition(target, actor=RESPONDER)
        if not res.allowed:
            self._resolve_gate(res.unresolved)
            res = self.engine.request_transition(target, actor=RESPONDER, confirm=True)
            if not res.allowed:  # hard gate with steps still open is impossible after resolution
                raise RuntimeError(f"gate still blocks: {res.unresolved}")
        self.trace["phases"][target.value] = self.clock.now()
        self._queue_log(f"phase:{target.value}", f"moved to {target.value}", self.clock.now(), f"log/phase/{target.value}")

    def close(self) -> None:
        assert self.engine is not None
        self.advance_to(self.clock.now() + _lognormal_ms(self.rng("handoff/close"), self.params.handoff_median, self.params.handoff_sigma))
        res = self.engine.close(actor=RESPONDER, summary="simulated run finished")
        if not res.allowed:
            self._resolve_gate(res.unresolved)
            res = self.engine.close(actor=RESPONDER, confirm=True, summary="simulated run finished")
        # Before closing, the team finishes its hand-kept timeline (manual conditions).
        # Entries still pending were written just before the close.

    def run(self) -> RunRecord:
        ack = _lognormal_ms(self.rng("ack"), self.params.ack_median, self.params.ack_sigma)
        self.clock.advance_to(START_MS + ack)
        self.engine = CaseEngine.open(
            self.store,
            self.clock,
            self.case_id,
            title=f"{self.v['id']} ({self.condition}, synthetic)",
            actor=RESPONDER,
            playbook=self.pb if self.ids else None,
            gate=self.cond["gate"],
        )
        self.trace["phases"]["detection"] = self.clock.now()
        try:
            self.advance_to(self.clock.now())
            for phase in Phase:
                if phase != Phase.DETECTION:
                    self.transition(phase)
                self.work_phase(phase)
            # Write pending timeline entries, then close.
            for item in list(self.logs):
                if item[0] > self.clock.now():
                    self.logs.remove(item)
                    self.logs.append((self.clock.now(), item[1], item[2], item[3], item[4]))
            self.logs.sort()
            self.advance_to(self.clock.now())
            self.close()
            self.trace["ended_by"] = "closed"
        except _Timeout:
            self.trace["ended_by"] = "t_max"
        self.trace["t_end"] = self.clock.now() if self.trace["ended_by"] == "closed" else self.deadline
        events = self.store.events(self.case_id)
        self.store.close()
        return RunRecord(self.case_id, self.v["id"], self.condition, 0, events, self.trace)


def run_t2(variant: dict[str, Any], condition: str, rep: int, playbook: Playbook, params: T2Params | None = None) -> RunRecord:
    if condition not in CONDITIONS:
        raise ValueError(f"unknown condition {condition!r}")
    record = _Run(variant, condition, rep, params or T2Params(), playbook).run()
    record.rep = rep
    return record
