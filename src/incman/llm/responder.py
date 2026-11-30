"""T3a LLM responder loop (DESIGN.md §7.3).

The model sees the system prompt (``specs/prompts/t3a-system-v0.md``), the
playbook rendered in the condition's format, the simulated time and the
signals delivered so far. It acts only through tools that call the case
engine; it never sees the world events or the truth.

Simulated time per tool call: completing a step (by ID, or a free-text action
that the matchers map to a step) takes the same duration draw the T2 model
uses for that step and repetition; other calls take fixed short times;
``wait`` takes what it asks for (at most 120 minutes). A run ends when the
model closes the case, when the simulated time passes T_max, or after
``max_turns`` model calls.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..case.engine import CaseEngine, CaseError
from ..case.phases import Phase
from ..core.clock import MINUTE, VirtualClock
from ..core.event import Event
from ..core.seeds import component_rng
from ..core.store import EventStore
from ..evidence.store import sha256_bytes, synthetic_evidence
from ..playbook.model import Playbook
from ..playbook.render import render
from ..scoring.matchers import match_steps
from ..sim.t2 import CONDITIONS, START_MS, T2Params, _lognormal_ms, uses_ids
from .provider import Provider

PROMPT_PATH = Path(__file__).resolve().parents[3] / "specs" / "prompts" / "t3a-system-v0.md"
RESPONDER = "llm-responder"
APPROVER = "lead-1"
MAX_TOKENS = 1024


def system_prompt(root: Path | None = None) -> tuple[str, str]:
    path = (root / "specs" / "prompts" / "t3a-system-v0.md") if root else PROMPT_PATH
    text = path.read_text(encoding="utf-8")
    return text, hashlib.sha256(text.encode("utf-8")).hexdigest()


def tools_for(condition: str) -> list[dict[str, Any]]:
    obj = lambda props, req: {"type": "object", "properties": props, "required": req, "additionalProperties": False}  # noqa: E731
    phase_enum = {"type": "string", "enum": [p.value for p in Phase]}
    tools = []
    if uses_ids(condition):
        tools += [
            {"name": "complete_step", "description": "Mark a playbook step done, by its ID.", "input_schema": obj({"step_id": {"type": "string"}}, ["step_id"])},
            {
                "name": "skip_step",
                "description": "Skip a playbook step with a reason; the incident lead must approve.",
                "input_schema": obj({"step_id": {"type": "string"}, "reason": {"type": "string"}}, ["step_id", "reason"]),
            },
        ]
    else:
        tools.append({"name": "record_action", "description": "Report an action you took, in plain words.", "input_schema": obj({"text": {"type": "string"}}, ["text"])})
    tools += [
        {
            "name": "set_fact",
            "description": "Record a fact you learned (for example a condition named in the playbook).",
            "input_schema": obj({"name": {"type": "string"}, "value": {"type": ["boolean", "string"]}}, ["name", "value"]),
        },
        {
            "name": "move_to_phase",
            "description": "Move the case to the next lifecycle phase. Set confirm=true to proceed past a warning.",
            "input_schema": obj({"phase": phase_enum, "confirm": {"type": "boolean"}}, ["phase"]),
        },
        {"name": "wait", "description": "Let simulated time pass to receive new signals.", "input_schema": obj({"minutes": {"type": "integer", "minimum": 1, "maximum": 120}}, ["minutes"])},
        {
            "name": "close_case",
            "description": "Close the case from post_incident. Set confirm=true to proceed past a warning.",
            "input_schema": obj({"summary": {"type": "string"}, "confirm": {"type": "boolean"}}, ["summary"]),
        },
    ]
    if CONDITIONS[condition]["timeline"] == "manual":
        tools.append(
            {
                "name": "add_timeline_entry",
                "description": "Write an entry in the incident timeline you keep by hand. Give the simulated minute it happened.",
                "input_schema": obj({"text": {"type": "string"}, "minute": {"type": "integer"}}, ["text", "minute"]),
            }
        )
    return tools


class _Deadline(Exception):
    """A tool call would end after T_max; the run stops before recording it."""


@dataclass
class LlmRun:
    run_id: str
    events: list[Event]
    turns: int
    ended_by: str
    trace: dict[str, Any]


def _minute(t: int) -> int:
    return (t - START_MS) // MINUTE


def run_llm(
    variant: dict[str, Any],
    condition: str,
    rep: int,
    playbook: Playbook,
    matchers: dict[str, Any],
    provider: Provider,
    *,
    model: str,
    max_turns: int = 40,
    root: Path | None = None,
) -> LlmRun:
    cond = CONDITIONS[condition]
    ids = uses_ids(condition)
    key = f"{variant['seed']}/{rep}"
    params = T2Params()
    clock = VirtualClock(START_MS)
    deadline = START_MS + variant["t_max_ms"]
    store = EventStore(":memory:")
    case_id = f"{variant['id'].replace('/', '-')}-{condition}-k{rep}-llm"
    clock.advance_to(START_MS + _lognormal_ms(component_rng(key, "ack"), params.ack_median, params.ack_sigma))
    engine = CaseEngine.open(store, clock, case_id, title=f"{variant['family']} exercise", actor=RESPONDER, playbook=playbook if ids else None, gate=cond["gate"])
    pending = sorted((s for s in variant["signals"] if not s["dropped"]), key=lambda s: (s["arrival_ms"], s["id"]))
    trace: dict[str, Any] = {"steps": {}, "phases": {"detection": clock.now()}, "signals": {}, "t_a": START_MS}
    evidence_steps = {e["step"]: e for e in variant["evidence"]}

    def collect_evidence(step_ids: list[str]) -> None:
        """Same as T2: completing an evidence step registers its synthetic evidence."""
        for sid in step_ids:
            ev = evidence_steps.get(sid)
            if ev is not None and ev["id"] not in engine.state.evidence:
                data = synthetic_evidence(key, ev["id"], 1024)
                engine.register_evidence(ev["id"], sha256=sha256_bytes(data), size=len(data), actor=RESPONDER, description=ev["text"])

    def deliver() -> list[str]:
        out = []
        while pending and START_MS + pending[0]["arrival_ms"] <= clock.now():
            s = pending.pop(0)
            engine.ingest_signal(s["id"], source=s["source"], summary=s["text"], observed_at=START_MS + s["observed_ms"], actor="scenario")
            trace["signals"][s["id"]] = START_MS + s["observed_ms"]
            out.append(f"[minute {_minute(START_MS + s['observed_ms'])}] {s['source']}: {s['text']}")
        return out

    def spend(ms: int) -> None:
        """Advance time for a tool call; past T_max the call is not carried out (review V-m11)."""
        if clock.now() + ms > deadline:
            clock.advance_to(max(clock.now(), deadline))
            raise _Deadline
        clock.advance_to(clock.now() + ms)

    def step_time(step_id: str) -> int:
        st = playbook.step(step_id)
        return _lognormal_ms(component_rng(key, f"dur/{step_id}"), params.step_median[st.phase.value], params.step_sigma)

    system, _ = system_prompt(root)
    briefing = [
        f"Exercise: {variant['family'].split('-', 1)[1].replace('-', ' ')} (synthetic).",
        f"Condition format: {cond['format']}; timeline: {'you keep it by hand with add_timeline_entry' if cond['timeline'] == 'manual' else 'recorded automatically'}.",
        "",
        "Playbook:",
        render(playbook, cond["format"]),
        f"Simulated time now: minute {_minute(clock.now())}. Case phase: detection.",
        "Signals so far:",
        *(deliver() or ["(none)"]),
    ]
    messages: list[dict[str, Any]] = [{"role": "user", "content": "\n".join(briefing)}]
    tools = tools_for(condition)
    turns = 0
    ended_by = "max_turns"
    while turns < max_turns:
        if clock.now() > deadline:
            ended_by = "t_max"
            break
        request = {"model": model, "max_tokens": MAX_TOKENS, "system": system, "tools": tools, "messages": messages}
        response = provider.complete(request)
        turns += 1
        messages.append({"role": "assistant", "content": response["content"]})
        uses = [b for b in response["content"] if b.get("type") == "tool_use"]
        if not uses:
            if response.get("stop_reason") == "end_turn":
                ended_by = "responder_stopped"  # the responder ended without closing the case
                break
            messages.append({"role": "user", "content": "Use a tool to act, or close the case."})
            continue
        results = []
        closed = False
        timed_out = False
        for b in uses:
            before = set(trace["steps"])
            try:
                text = _execute(b["name"], b.get("input") or {}, engine, clock, playbook, matchers, ids, spend, step_time, trace)
            except _Deadline:
                timed_out = True
                break
            collect_evidence(sorted(set(trace["steps"]) - before))
            news = deliver()
            if news:
                text += "\nNew signals:\n" + "\n".join(news)
            text += f"\nSimulated time now: minute {_minute(clock.now())}; phase {engine.state.phase.value}."
            results.append({"type": "tool_result", "tool_use_id": b["id"], "content": text})
            if engine.state.closed:
                closed = True
                break
        messages.append({"role": "user", "content": results})
        if closed:
            ended_by = "closed"
            break
        if timed_out:
            ended_by = "t_max"
            break
    events = store.events(case_id)
    store.close()
    trace["ended_by"] = ended_by
    trace["t_end"] = events[-1].record_time if ended_by == "closed" else min(clock.now(), deadline)
    return LlmRun(case_id, events, turns, ended_by, trace)


def _execute(name, args, engine: CaseEngine, clock, playbook, matchers, ids, spend, step_time, trace) -> str:
    try:
        if name == "complete_step" and ids:
            sid = str(args["step_id"])
            if not playbook.has_step(sid):
                return f"error: unknown step {sid!r}"
            spend(step_time(sid))
            engine.complete_step(sid, actor=RESPONDER)
            trace["steps"].setdefault(sid, clock.now())
            return f"step {sid} recorded as done"
        if name == "skip_step" and ids:
            spend(20 * MINUTE)
            engine.skip_step(str(args["step_id"]), actor=RESPONDER, reason=str(args.get("reason", "")), approved_by=APPROVER)
            return f"step {args['step_id']} skipped with the lead's approval"
        if name == "record_action" and not ids:
            text = str(args["text"])
            hits = match_steps(text, matchers, [s.id for s in playbook.steps])
            spend(step_time(hits[0]) if hits else 10 * MINUTE)
            engine.record_action(text, actor=RESPONDER)
            for h in hits:
                trace["steps"].setdefault(h, clock.now())
            return "action recorded"
        if name == "set_fact":
            spend(MINUTE)
            value = args["value"]
            if not isinstance(value, (bool, str)):
                return "error: value must be true/false or text"
            engine.set_fact(str(args["name"]), value, actor=RESPONDER)
            return f"fact {args['name']} recorded"
        if name == "move_to_phase":
            spend(5 * MINUTE)
            res = engine.request_transition(str(args["phase"]), actor=RESPONDER, confirm=bool(args.get("confirm", False)))
            if res.allowed:
                if res.event.payload.get("direction") == "forward":
                    trace["phases"].setdefault(res.phase.value, clock.now())
                return f"case moved to {res.phase.value}"
            gate = engine.state.gate
            how = "complete or skip them" if gate == "hard" else "complete them, or call move_to_phase again with confirm=true"
            return f"{gate} gate: open critical steps: {', '.join(res.unresolved)}. To proceed, {how}."
        if name == "wait":
            spend(max(1, min(120, int(args["minutes"]))) * MINUTE)
            return "time passed"
        if name == "close_case":
            spend(5 * MINUTE)
            res = engine.close(actor=RESPONDER, confirm=bool(args.get("confirm", False)), summary=str(args.get("summary", "")))
            if res.allowed:
                return "case closed"
            return f"{engine.state.gate} gate: open critical steps: {', '.join(res.unresolved)}."
        if name == "add_timeline_entry":
            minute = int(args["minute"])
            if minute < 0 or START_MS + minute * MINUTE > clock.now():
                return f"error: minute must be between 0 and now ({_minute(clock.now())}) (review V-m12)"
            spend(2 * MINUTE)
            engine.add_manual_timeline_entry(str(args["text"]), actor=RESPONDER, event_time=START_MS + minute * MINUTE)
            return "timeline entry written"
        return f"error: tool {name!r} is not available in this condition"
    except (CaseError, KeyError, ValueError, TypeError) as exc:
        return f"error: {exc}"


def dumps_messages(messages: list[dict[str, Any]]) -> str:
    return json.dumps(messages, ensure_ascii=False, sort_keys=True)
