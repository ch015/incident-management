"""Review v0.2: V-m4 (phase matchers in specs), V-m5 (trace_from_log t_a), V-m7 (raw precision),
V-m11 (t_decl after T_end censored), V-m16 (text-branch matching, tau_b, time semantics, KM censoring)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
import yaml

from incman.case.engine import CaseEngine
from incman.case.phases import Phase
from incman.core.clock import MINUTE, VirtualClock
from incman.core.store import EventStore
from incman.scoring.matchers import PHASE_MATCHERS, matches
from incman.scoring.run_score import score_run, trace_from_log
from incman.sim.scenario import generate_variant, load_all
from incman.sim.t2 import START_MS, run_t2

from .conftest import T0
from .test_t2_scoring import GOLDEN_VARIANT, _golden_log

ROOT = Path(__file__).resolve().parents[1]


def test_started_recovery_matches_only_recovery():
    assert [p for p, m in PHASE_MATCHERS.items() if matches(m, "started recovery")] == ["recovery"]


def test_phase_matchers_live_in_specs_and_are_part_of_the_template_hash():
    data = yaml.safe_load((ROOT / "specs" / "matchers" / "phases.yaml").read_text(encoding="utf-8"))
    assert data["phases"] == PHASE_MATCHERS
    t = load_all(ROOT)[0]
    raw = (t.path / "template.yaml").read_bytes() + b"\x00" + (t.path / "matchers.yaml").read_bytes()
    assert t.sha256 != hashlib.sha256(raw).hexdigest()  # phase matcher file is included


def test_trace_from_log_needs_t_a_and_scores():
    t = load_all(ROOT)[0]
    v = json.loads(generate_variant(t, 5).to_json())
    r = run_t2(v, "C1-soft", 0, t.playbook)
    with pytest.raises(TypeError):
        trace_from_log(r.events)  # type: ignore[call-arg]
    tr = trace_from_log(r.events, t_a=START_MS)
    assert tr["t_a"] == START_MS
    assert score_run(v, "C1-soft", True, r.events, tr, t.matchers, t.signal_matchers)["ttc_decl_ms"] is not None


def test_auto_timeline_reports_raw_precision(small_playbook):
    events, trace = _golden_log(small_playbook, manual=False)
    tl = score_run(GOLDEN_VARIANT, "C3-soft", False, events, trace, {}, {})["timeline"]
    assert tl["entries_raw"] == len(events)
    assert tl["precision_raw"] == pytest.approx(3 / len(events))


def test_transition_after_t_end_is_censored(small_playbook):
    events, trace = _golden_log(small_playbook, manual=False)
    trace["t_end"] = T0 + 45 * MINUTE  # containment -> eradication happened at +50
    s = score_run(GOLDEN_VARIANT, "C3-soft", False, events, trace, {}, {})
    assert s["ttc_decl_ms"] is None and s["ttc_decl_censored"] is True
    assert s["ttr_ms"] is None


def _text_log(small_playbook):
    clock = VirtualClock(T0)
    store = EventStore(":memory:")
    clock.advance_to(T0 + 5 * MINUTE)
    eng = CaseEngine.open(store, clock, "g", title="g", actor="r", playbook=small_playbook, gate="none")
    eng.ingest_signal("s1", source="x", summary="alert", observed_at=T0)
    for m, target in [(10, Phase.TRIAGE), (20, Phase.CONTAINMENT)]:
        clock.advance_to(T0 + m * MINUTE)
        eng.request_transition(target, actor="r")
    clock.advance_to(T0 + 40 * MINUTE)
    eng.complete_step("contain-a", actor="r")
    clock.advance_to(T0 + 50 * MINUTE)
    eng.request_transition(Phase.ERADICATION, actor="r")
    clock.advance_to(T0 + 60 * MINUTE)
    # text-only entries (no ref), as people and LLMs write them
    eng.add_manual_timeline_entry("Alert first received", actor="r", event_time=T0 + 1 * MINUTE)
    eng.add_manual_timeline_entry("Contained host A", actor="r", event_time=T0 + 39 * MINUTE)
    eng.add_manual_timeline_entry("containment done", actor="r", event_time=T0 + 60 * MINUTE)  # written at record time
    events = store.events("g")
    trace = trace_from_log(events, t_a=T0)
    return events, trace


def test_text_entries_match_by_keywords_with_tau_and_time_semantics(small_playbook):
    events, trace = _text_log(small_playbook)
    variant = {**GOLDEN_VARIANT, "t_max_ms": 600 * MINUTE}
    tl = score_run(variant, "B1", True, events, trace, {"contain-a": [["contain"], ["host a"]]}, {"s1": [["alert"]]})["timeline"]
    # delta = max(60 s, 0.05 * 600 min) = 30 min; all three match
    assert tl["recall"] == 1.0 and tl["entries"] == 3
    assert tl["order_tau_b"] == 1.0
    # "containment done" carries its record time (60) while truth is 50; |60-50| = 10 min <= delta,
    # so it is not a semantics error by the definition (needs |t_g - rt| > delta)
    assert tl["time_semantics_error"] == 0.0


def test_km_median_with_censored_runs():
    from incman.scoring.stats import kaplan_meier_median

    # two observed (10, 20), two censored at 15 and 30: S(10)=3/4, S(20)=3/4*1/2=0.375 -> median 20
    assert kaplan_meier_median([(10, True), (15, False), (20, True), (30, False)]) == 20
