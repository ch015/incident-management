"""Per-run scores (DESIGN.md §6.1–§6.4). Deterministic; no LLM judging.

Inputs: the variant (truth), the condition, the run's event log, and a trace
of true times. For simulated runs the trace comes from the simulator (the
time an action really finished, which the log only sees after a report lag).
For LLM and human runs the responder loop (``llm/responder.py``) builds the
trace from engine record times. ``trace_from_log`` rebuilds such a trace from
a stored log alone; the first alert time ``t_a`` must be given because the log
does not mark which signal was the alert.

Times after ``T_end`` are censored: completions are dropped and a phase
change (``t_decl``, ``t_rec``) recorded after ``T_end`` counts as not reached.

Pre-registered rules applied here (§6.2): a skipped step counts as omitted; a
step not completed by T_end counts as omitted; free-text actions are mapped
to steps by keyword matchers (§6.2); a G_s step item is only expected when
the step was actually done (there is nothing to record otherwise).
"""

from __future__ import annotations

import statistics
from collections.abc import Sequence
from typing import Any

from ..core.event import Event
from ..timeline.projection import SUMMARY_TYPES
from .assign import max_matching_min_cost
from .matchers import PHASE_MATCHERS, Matcher, match_steps, matches

DELTA_FACTORS = (0.25, 0.5, 1, 2, 4)
EPS_MS = 1000


def _completions(events: Sequence[Event], matchers: dict[str, Matcher], candidates: list[str]) -> tuple[dict[str, int], dict[str, int], list[int]]:
    """Completed steps -> record time, skipped -> record time, unmatched free-text actions."""
    done: dict[str, int] = {}
    skipped: dict[str, int] = {}
    unmatched: list[int] = []
    for e in events:
        if e.type == "step_completed":
            done.setdefault(e.payload["step_id"], e.record_time)
        elif e.type == "step_skipped":
            skipped.setdefault(e.payload["step_id"], e.record_time)
        elif e.type == "action_recorded":
            hits = [s for s in match_steps(e.payload["text"], matchers, candidates) if s not in done]
            if not hits:
                unmatched.append(e.seq)
            for s in hits:
                done[s] = e.record_time
    return done, skipped, unmatched


def _phase_time(events: Sequence[Event], source: str, target: str) -> int | None:
    for e in events:
        if e.type == "phase_changed" and e.payload.get("from") == source and e.payload.get("to") == target:
            return e.record_time
    return None


def _ratio(num: float, den: float) -> float | None:
    return None if den == 0 else num / den


def _kendall_tau_b(xs: list[int], ys: list[int]) -> float | None:
    n = len(xs)
    if n < 3:
        return None
    conc = disc = tx = ty = 0
    for i in range(n):
        for j in range(i + 1, n):
            dx = (xs[i] > xs[j]) - (xs[i] < xs[j])
            dy = (ys[i] > ys[j]) - (ys[i] < ys[j])
            if dx == 0 and dy == 0:
                continue
            if dx == 0:
                tx += 1
            elif dy == 0:
                ty += 1
            elif dx == dy:
                conc += 1
            else:
                disc += 1
    den = ((conc + disc + tx) * (conc + disc + ty)) ** 0.5
    return None if den == 0 else (conc - disc) / den


def _p90(values: list[int]) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = max(0, int(-(-0.9 * len(s) // 1)) - 1)  # nearest-rank
    return float(s[k])


def timeline_entries(events: Sequence[Event], manual: bool, matchers: dict[str, Matcher], candidates: list[str], raw: bool = False) -> list[dict[str, Any]]:
    """L_x as (refs, t_hat, record_time, text). Manual: hand-kept entries; auto: the summary
    projection, or with ``raw`` the full projection (every event, §6.3 raw timeline)."""
    out = []
    for e in sorted(events, key=lambda x: (x.event_time, x.seq)):
        if manual:
            if e.type != "manual_timeline_entry":
                continue
            refs = [e.payload["ref"]] if e.payload.get("ref") else []
            out.append({"refs": refs, "t": e.event_time, "rt": e.record_time, "text": e.payload["text"]})
            continue
        if e.type not in SUMMARY_TYPES and not raw:
            continue
        refs: list[str] = []
        text = ""
        if e.type == "signal_received":
            refs, text = [f"signal:{e.payload['signal_id']}"], e.payload["summary"]
        elif e.type == "step_completed":
            refs = [f"step:{e.payload['step_id']}"]
        elif e.type == "action_recorded":
            refs, text = [f"step:{s}" for s in match_steps(e.payload["text"], matchers, candidates)], e.payload["text"]
        elif e.type == "phase_changed" and e.payload.get("direction") == "forward":
            refs = [f"phase:{e.payload['to']}"]
        out.append({"refs": refs, "t": e.event_time, "rt": e.record_time, "text": text})
    return out


def _item_matches(ref: str, entry: dict[str, Any], step_m: dict[str, Matcher], signal_m: dict[str, Matcher]) -> bool:
    if ref in entry["refs"]:
        return True
    if entry["refs"] or not entry["text"]:
        return False  # structured entries match by ref only; text entries by keywords
    kind, _, target = ref.partition(":")
    m = step_m.get(target) if kind == "step" else signal_m.get(target) if kind == "signal" else PHASE_MATCHERS.get(target)
    return bool(m) and matches(m, entry["text"])


def score_timeline(variant: dict[str, Any], entries: list[dict[str, Any]], trace: dict[str, Any], step_m, signal_m, raw_entries: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    t_a = trace["t_a"]
    t_rec = trace["phases"].get("post_incident")
    scale = (t_rec - t_a) if t_rec else variant["t_max_ms"]
    base_delta = max(60_000, int(0.05 * scale))
    gold = []
    for ref in variant["timeline"]:
        kind, _, target = ref.partition(":")
        t_g = {"signal": trace["signals"], "step": trace["steps"], "phase": trace["phases"]}[kind].get(target)
        if t_g is not None:
            gold.append((ref, t_g))

    def match(delta: int) -> list[tuple[int, int]]:
        cost = [[(abs(e["t"] - t_g) if abs(e["t"] - t_g) <= delta and _item_matches(ref, e, step_m, signal_m) else None) for e in entries] for ref, t_g in gold]
        return max_matching_min_cost(cost) if gold and entries else []

    pairs = match(base_delta)
    errors = [abs(entries[j]["t"] - gold[i][1]) for i, j in pairs]
    by_gold = sorted(pairs)
    tau = _kendall_tau_b([entries[j]["t"] for _, j in by_gold], [gold[i][1] for i, _ in by_gold])
    semantics = [
        1
        for i, j in pairs
        if abs(entries[j]["t"] - entries[j]["rt"]) <= EPS_MS and abs(gold[i][1] - entries[j]["rt"]) > base_delta
    ]
    sensitivity = {}
    for f in DELTA_FACTORS:
        m = match(int(base_delta * f))
        sensitivity[str(f)] = {"recall": _ratio(len(m), len(gold)), "precision": _ratio(len(m), len(entries))}
    raw_entries = entries if raw_entries is None else raw_entries
    raw_pairs = match(base_delta) if raw_entries is entries else _match_with(raw_entries, gold, base_delta, step_m, signal_m)
    return {
        "gold_items": len(gold),
        "entries": len(entries),
        "entries_raw": len(raw_entries),
        "precision_raw": _ratio(len(raw_pairs), len(raw_entries)),
        "delta_ms": base_delta,
        "recall": _ratio(len(pairs), len(gold)),
        "precision": _ratio(len(pairs), len(entries)),
        "timestamp_error_median_ms": float(statistics.median(errors)) if errors else None,
        "timestamp_error_p90_ms": _p90(errors),
        "order_tau_b": tau,
        "time_semantics_error": _ratio(len(semantics), len(pairs)),
        "delta_sensitivity": sensitivity,
        "missed": [gold[i][0] for i in range(len(gold)) if i not in {a for a, _ in pairs}],
    }


def _match_with(entries, gold, delta, step_m, signal_m):
    cost = [[(abs(e["t"] - t_g) if abs(e["t"] - t_g) <= delta and _item_matches(ref, e, step_m, signal_m) else None) for e in entries] for ref, t_g in gold]
    return max_matching_min_cost(cost) if gold and entries else []


def score_run(
    variant: dict[str, Any],
    condition: str,
    manual_timeline: bool,
    events: Sequence[Event],
    trace: dict[str, Any],
    step_matchers: dict[str, Matcher],
    signal_matchers: dict[str, Matcher],
) -> dict[str, Any]:
    required = variant["required"]
    weights = {s: r["weight"] for s, r in required.items()}
    critical = {s for s, w in weights.items() if w == 9}
    candidates = sorted(set(required) | set(variant["optional"]) | set(step_matchers))
    done, skipped, unmatched = _completions(events, step_matchers, candidates)
    t_end = trace["t_end"]
    done = {s: t for s, t in done.items() if t <= t_end}
    completed = set(done)
    req = set(required)
    omitted = req - completed
    r9_missing = critical - completed
    pairs = [(a, b) for a, b in variant["precedence"] if a in completed and b in completed]
    violations = [(a, b) for a, b in pairs if done[b] < done[a]]
    spurious = completed - req - set(variant["optional"])

    t_a = trace["t_a"]
    opened = next((e.record_time for e in events if e.type == "case_opened"), None)
    t_decl = _phase_time(events, "containment", "eradication")
    t_rec = _phase_time(events, "recovery", "post_incident")
    # Censor phase changes recorded after T_end (review V-m11).
    t_decl = t_decl if t_decl is not None and t_decl <= t_end else None
    t_rec = t_rec if t_rec is not None and t_rec <= t_end else None
    contain_crit = {s for s in critical if required[s]["phase"] == "containment"}
    t_full = None
    if contain_crit <= completed:
        t_full = max(done[s] for s in contain_crit) if contain_crit else t_decl
    within = t_decl is not None and t_decl <= t_a + variant["t_max_ms"]
    contain_missing = contain_crit - completed

    ev_items = variant["evidence"]
    registered = {e.payload["evidence_id"] for e in events if e.type == "evidence_registered"}
    entries = timeline_entries(events, manual_timeline, step_matchers, candidates)
    raw = entries if manual_timeline else timeline_entries(events, False, step_matchers, candidates, raw=True)
    return {
        "variant": variant["id"],
        "family": variant["family"],
        "split": variant["split"],
        "condition": condition,
        "ended_by": trace["ended_by"],
        "omission_rate": len(omitted) / len(req),
        "weighted_omission_rate": sum(weights[s] for s in omitted) / sum(weights.values()),
        "critical_omission_rate": len(r9_missing) / len(critical),
        "critical_omission_run": bool(r9_missing),
        "skip_rate": len(set(skipped) & req) / len(req),
        "order_violation_rate": _ratio(len(violations), len(pairs)),
        "spurious_action_rate": _ratio(len(spurious) + len(unmatched), len(completed) + len(unmatched)),
        "phase_regressions": sum(1 for e in events if e.type == "phase_changed" and e.payload.get("direction") == "backward"),
        "omitted": sorted(omitted),
        "tta_ms": None if opened is None else opened - t_a,
        "ttc_decl_ms": None if t_decl is None else t_decl - t_a,
        "ttc_decl_censored": t_decl is None,
        "ttc_full_ms": None if t_full is None else t_full - t_a,
        "ttr_ms": None if t_rec is None else t_rec - t_a,
        "clean_containment": bool(within and not contain_missing),
        "sla_breach": t_decl is None or (t_decl - t_a) > variant["d_contain_ms"],
        "gate_warnings": sum(1 for e in events if e.type == "gate_warning"),
        "gate_blocks": sum(1 for e in events if e.type == "gate_blocked"),
        "custody_completeness": _ratio(len({e["id"] for e in ev_items} & registered), len(ev_items)),
        "timeline": score_timeline(variant, entries, trace, step_matchers, signal_matchers, raw),
    }


def trace_from_log(events: Sequence[Event], *, t_a: int) -> dict[str, Any]:
    """True times taken from a stored log (record times; no hidden simulator times).

    ``t_a`` (first alert, ms) is required: the log does not say which signal was
    the alert (review V-m5). Free-text actions are not mapped here; use the
    responder loop's trace for those runs.
    """
    trace: dict[str, Any] = {"steps": {}, "phases": {}, "signals": {}, "t_a": t_a, "ended_by": "t_max", "t_end": None}
    for e in events:
        if e.type == "case_opened":
            trace["phases"]["detection"] = e.record_time
        elif e.type == "signal_received":
            trace["signals"].setdefault(e.payload["signal_id"], e.event_time)
        elif e.type == "step_completed":
            trace["steps"].setdefault(e.payload["step_id"], e.record_time)
        elif e.type == "phase_changed" and e.payload.get("direction") == "forward":
            trace["phases"].setdefault(e.payload["to"], e.record_time)
        elif e.type == "case_closed":
            trace["ended_by"] = "closed"
    trace["t_end"] = events[-1].record_time if events else None
    return trace
