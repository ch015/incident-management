"""T2 responder, scorer, statistics and experiment runner (DESIGN.md §6, §7.1)."""

from __future__ import annotations

import itertools
import json
import random
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from incman.case.engine import CaseEngine
from incman.case.phases import Phase
from incman.core.clock import MINUTE, VirtualClock
from incman.core.store import EventStore
from incman.scoring.assign import max_matching_min_cost
from incman.scoring.run_score import score_run, trace_from_log
from incman.scoring.stats import holm, kaplan_meier_median, sign_flip_test
from incman.sim.experiment import run
from incman.sim.scenario import generate_variant, load_all
from incman.sim.t2 import CONDITIONS, T2Params, run_t2

from .conftest import T0

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = {t.family: t for t in load_all(ROOT)}


# -- assignment ------------------------------------------------------------------
@given(st.lists(st.lists(st.one_of(st.none(), st.integers(0, 50)), min_size=1, max_size=4), min_size=1, max_size=4))
def test_assignment_is_max_cardinality_then_min_cost(rows):
    width = min(len(r) for r in rows)
    cost = [r[:width] for r in rows]
    got = max_matching_min_cost(cost)
    assert len({i for i, _ in got}) == len(got) == len({j for _, j in got})
    best = (0, 0)
    n, m = len(cost), width
    for k in range(min(n, m), 0, -1):
        for rs in itertools.combinations(range(n), k):
            for cs in itertools.permutations(range(m), k):
                if all(cost[i][j] is not None for i, j in zip(rs, cs)):
                    c = sum(cost[i][j] for i, j in zip(rs, cs))
                    if (k, -c) > (best[0], -best[1]) or best == (0, 0):
                        best = max(best, (k, c), key=lambda x: (x[0], -x[1]))
        if best[0]:
            break
    assert len(got) == best[0]
    if got:
        assert sum(cost[i][j] for i, j in got) == best[1]


# -- statistics ----------------------------------------------------------------------
def test_sign_flip_exact_p_and_ci():
    res = sign_flip_test({f"f{i}": -1.0 - i / 10 for i in range(10)}, direction="less")
    assert res["permutations"] == 1024 and res["p_one_sided"] == pytest.approx(1 / 1024)
    lo, hi = res["ci95"]
    assert lo < res["statistic"] < hi < 0
    assert sign_flip_test({"a": 1.0, "b": 2.0}, direction="greater")["ci95"] is None  # 2 families cannot reject


def test_holm_and_km():
    adj = holm({"a": 0.01, "b": 0.04, "c": 0.03})
    assert adj == {"a": pytest.approx(0.03), "c": pytest.approx(0.06), "b": pytest.approx(0.06)}
    assert kaplan_meier_median([(1, True), (2, True), (3, True), (4, False)]) == 2
    assert kaplan_meier_median([(1, False), (2, False)]) is None


# -- golden log -------------------------------------------------------------------------
GOLDEN_VARIANT = {
    "id": "golden/v0", "family": "golden", "split": "test", "traits": {}, "t_max_ms": 600 * MINUTE, "d_contain_ms": 45 * MINUTE,
    "required": {
        "triage-a": {"weight": 9, "phase": "triage", "in_playbook": True},
        "contain-a": {"weight": 9, "phase": "containment", "in_playbook": True},
        "contain-b": {"weight": 3, "phase": "containment", "in_playbook": True},
        "eradicate-a": {"weight": 9, "phase": "eradication", "in_playbook": True},
        "review": {"weight": 9, "phase": "post_incident", "in_playbook": True},
    },
    "optional": ["recover-a"],
    "precedence": [["contain-a", "contain-b"]],
    "timeline": ["signal:s1", "step:contain-a", "phase:eradication"],
    "evidence": [],
}


def _golden_log(small_playbook, manual: bool):
    clock = VirtualClock(T0)
    store = EventStore(":memory:")
    at = lambda m: clock.advance_to(T0 + m * MINUTE)  # noqa: E731
    at(5)
    eng = CaseEngine.open(store, clock, "g", title="golden", actor="r", playbook=small_playbook, gate="none")
    eng.ingest_signal("s1", source="x", summary="alert", observed_at=T0)
    for minute, action in [
        (10, ("move", Phase.TRIAGE)), (15, ("done", "triage-a")), (20, ("move", Phase.CONTAINMENT)),
        (30, ("done", "contain-b")), (40, ("done", "contain-a")), (50, ("move", Phase.ERADICATION)),
        (60, ("move", Phase.RECOVERY)), (70, ("done", "recover-a")), (80, ("move", Phase.POST_INCIDENT)), (90, ("done", "review")),
    ]:
        at(minute)
        kind, arg = action
        eng.request_transition(arg, actor="r") if kind == "move" else eng.complete_step(arg, actor="r")
    if manual:
        at(92)
        eng.add_manual_timeline_entry("alert came in", actor="r", event_time=T0 + 10 * MINUTE, ref="signal:s1")
        eng.add_manual_timeline_entry("contained A", actor="r", event_time=T0 + 40 * MINUTE, ref="step:contain-a")
    at(95)
    eng.close(actor="r", summary="done")
    events = store.events("g")
    trace = trace_from_log(events)
    trace["t_a"] = T0
    return events, trace


def test_golden_log_scores(small_playbook):
    events, trace = _golden_log(small_playbook, manual=False)
    s = score_run(GOLDEN_VARIANT, "C3-soft", False, events, trace, {}, {})
    assert s["omitted"] == ["eradicate-a"]
    assert s["omission_rate"] == pytest.approx(0.2)
    assert s["weighted_omission_rate"] == pytest.approx(9 / 39)
    assert s["critical_omission_rate"] == pytest.approx(0.25) and s["critical_omission_run"] is True
    assert s["order_violation_rate"] == 1.0
    assert s["spurious_action_rate"] == 0.0
    assert (s["tta_ms"], s["ttc_decl_ms"], s["ttr_ms"]) == (5 * MINUTE, 50 * MINUTE, 80 * MINUTE)
    assert s["clean_containment"] is True and s["sla_breach"] is True
    tl = s["timeline"]
    assert tl["delta_ms"] == 4 * MINUTE
    assert tl["recall"] == 1.0 and tl["entries"] == 13 and tl["precision"] == pytest.approx(3 / 13)


def test_golden_log_manual_timeline(small_playbook):
    events, trace = _golden_log(small_playbook, manual=True)
    tl = score_run(GOLDEN_VARIANT, "C1-soft", True, events, trace, {}, {})["timeline"]
    assert tl["entries"] == 2
    assert tl["recall"] == pytest.approx(1 / 3) and tl["precision"] == pytest.approx(1 / 2)
    assert tl["missed"] == ["signal:s1", "phase:eradication"]


# -- T2 responder ---------------------------------------------------------------------
def _variant(family="s02-ransomware-fileserver", i=0):
    return json.loads(generate_variant(TEMPLATES[family], i).to_json())


def test_t2_run_is_deterministic_and_shares_random_draws_across_conditions():
    v = _variant()
    pb = TEMPLATES[v["family"]].playbook
    a = run_t2(v, "C1-soft", 1, pb)
    b = run_t2(v, "C1-soft", 1, pb)
    assert [e.hash for e in a.events] == [e.hash for e in b.events]
    forgotten = {c: run_t2(v, c, 1, pb).trace["forgotten"] for c in CONDITIONS}
    assert len({tuple(f) for f in forgotten.values()}) == 1


def test_hard_gate_never_leaves_an_open_critical_step_behind():
    params = T2Params(p_forget=0.5, p_heed=0.3)
    for family, t in TEMPLATES.items():
        v = json.loads(generate_variant(t, 0).to_json())
        rec = run_t2(v, "C1-hard", 0, t.playbook, params)
        for e in rec.events:
            if e.type in ("phase_changed", "case_closed"):
                assert not e.payload.get("open_critical"), (family, e.seq)


def test_free_text_and_id_conditions_score_the_same_without_gates():
    """With no gate and one worker, B1 (text + matchers) and an ID run see the same omissions."""
    params = T2Params(team_size=1, p_heed=0.0)
    for family, t in TEMPLATES.items():
        v = json.loads(generate_variant(t, 3).to_json())
        b1 = run_t2(v, "B1", 0, t.playbook, params)
        s_b1 = score_run(v, "B1", True, b1.events, b1.trace, t.matchers, t.signal_matchers)
        c1 = run_t2(v, "C1-soft", 0, t.playbook, params)
        s_c1 = score_run(v, "C1-soft", True, c1.events, c1.trace, t.matchers, t.signal_matchers)
        assert s_b1["omitted"] == s_c1["omitted"], family


def test_unknown_parameter_is_rejected():
    with pytest.raises(ValueError):
        T2Params.from_dict({"p_forgett": 0.1})


# -- experiment runner -----------------------------------------------------------------
def _cfg(tmp_path, text):
    p = tmp_path / "exp.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def test_t2_experiment_outputs_are_byte_identical(tmp_path):
    cfg = _cfg(tmp_path, "format: incman-experiment/v0\nkind: t2\nname: t\nsplit: test\nfamilies: [s01-phishing-mailbox, s08-lost-laptop]\nconditions: [B1, C1-soft, C2]\nreps: 2\n")
    run(cfg, tmp_path / "a", root=ROOT)
    run(cfg, tmp_path / "b", root=ROOT)
    for name in ("runs.jsonl", "summary.json", "report.md"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()
    summary = json.loads((tmp_path / "a" / "summary.json").read_text(encoding="utf-8"))
    assert summary["runs"] == 2 * 3 * 3 * 2
    assert "H3" in summary["points"][0]["tests"]


def test_sample_mode_runs_fewer_items(tmp_path):
    cfg = _cfg(tmp_path, "format: incman-experiment/v0\nkind: t2\nname: t\nsplit: dev\nreps: 1\n")
    result = run(cfg, tmp_path / "o", root=ROOT, sample=7)
    assert result["runs"] == 7 and result["planned_runs"] == 50 * 6
