import pytest

from incman.case.engine import CaseEngine, CaseError
from incman.case.phases import Phase, TransitionError
from incman.case.state import ReplayError, replay
from incman.core.clock import MINUTE, VirtualClock
from incman.playbook.model import load_playbook

from .conftest import FIXTURES, T0, open_case


def to_containment(engine):
    engine.request_transition(Phase.TRIAGE, actor="a1")
    engine.complete_step("triage-a", actor="a1")
    assert engine.request_transition(Phase.CONTAINMENT, actor="a1").allowed


def test_open_twice_is_rejected(store, small_playbook):
    open_case(store, small_playbook)
    with pytest.raises(CaseError):
        open_case(store, small_playbook)


def test_unknown_gate_mode(store, small_playbook):
    with pytest.raises(CaseError):
        open_case(store, small_playbook, gate="strict")


def test_forward_one_phase_at_a_time(store, small_playbook):
    engine = open_case(store, small_playbook)
    with pytest.raises(TransitionError):
        engine.request_transition(Phase.CONTAINMENT, actor="a1")
    with pytest.raises(TransitionError):
        engine.request_transition(Phase.DETECTION, actor="a1")


def test_backward_moves_count_as_regressions_and_skip_the_gate(store, small_playbook):
    engine = open_case(store, small_playbook, gate="hard")
    to_containment(engine)
    result = engine.request_transition(Phase.TRIAGE, actor="a1")
    assert result.allowed and engine.state.regressions == 1


def test_soft_gate_warns_then_allows_with_confirmation(store, small_playbook):
    engine = open_case(store, small_playbook, gate="soft")
    to_containment(engine)
    first = engine.request_transition(Phase.ERADICATION, actor="a1")
    assert not first.allowed and first.unresolved == ("contain-a",)
    assert first.event.type == "gate_warning" and engine.state.phase == Phase.CONTAINMENT
    second = engine.request_transition(Phase.ERADICATION, actor="a1", confirm=True)
    assert second.allowed and second.event.payload["open_critical"] == ["contain-a"]
    assert second.event.payload["confirmed"] is True


def test_hard_gate_ignores_confirmation(store, small_playbook):
    engine = open_case(store, small_playbook, gate="hard")
    to_containment(engine)
    result = engine.request_transition(Phase.ERADICATION, actor="a1", confirm=True)
    assert not result.allowed and result.event.type == "gate_blocked"
    engine.complete_step("contain-a", actor="a1")
    assert engine.request_transition(Phase.ERADICATION, actor="a1").allowed


def test_none_gate_records_open_critical_steps(store, small_playbook):
    engine = open_case(store, small_playbook, gate="none")
    engine.request_transition(Phase.TRIAGE, actor="a1")
    result = engine.request_transition(Phase.CONTAINMENT, actor="a1")
    assert result.allowed and result.event.payload["open_critical"] == ["triage-a"]


def test_skip_needs_reason_and_a_different_approver(store, small_playbook):
    engine = open_case(store, small_playbook, gate="hard")
    to_containment(engine)
    with pytest.raises(CaseError):
        engine.skip_step("contain-a", actor="a1", reason="", approved_by="lead")
    with pytest.raises(CaseError):
        engine.skip_step("contain-a", actor="a1", reason="host offline", approved_by="a1")
    engine.skip_step("contain-a", actor="a1", reason="host offline", approved_by="lead")
    assert engine.request_transition(Phase.ERADICATION, actor="a1").allowed
    assert "contain-a" in engine.state.skipped


def test_conditional_step_joins_the_gate_when_its_fact_holds(store, small_playbook):
    engine = open_case(store, small_playbook, gate="hard")
    to_containment(engine)
    engine.complete_step("contain-a", actor="a1")
    with pytest.raises(CaseError, match="does not apply"):
        engine.complete_step("contain-c", actor="a1")
    engine.set_fact("backup", True, actor="a1")
    blocked = engine.request_transition(Phase.ERADICATION, actor="a1")
    assert blocked.unresolved == ("contain-c",)
    engine.complete_step("contain-c", actor="a1")
    assert engine.request_transition(Phase.ERADICATION, actor="a1").allowed


def test_step_rules(store, small_playbook):
    engine = open_case(store, small_playbook)
    e = engine.complete_step("eradicate-a", actor="a1")  # early and out of order: allowed, recorded
    assert e.payload["pending_predecessors"] == ["contain-a"] and e.payload["case_phase"] == "detection"
    with pytest.raises(CaseError):
        engine.complete_step("eradicate-a", actor="a1")
    with pytest.raises(Exception):
        engine.complete_step("missing", actor="a1")
    with pytest.raises(CaseError):
        engine.set_fact("x", 1.5, actor="a1")


def test_case_without_playbook(store):
    engine = open_case(store, None, gate="hard")
    assert engine.request_transition(Phase.TRIAGE, actor="a1").allowed
    with pytest.raises(CaseError):
        engine.complete_step("x", actor="a1")


def test_close_rules(store, small_playbook):
    engine = open_case(store, small_playbook, gate="hard")
    with pytest.raises(CaseError, match="post_incident"):
        engine.close(actor="a1")
    for step in ["triage-a", "contain-a", "eradicate-a"]:
        engine.complete_step(step, actor="a1")
    for phase in list(Phase)[1:]:
        assert engine.request_transition(phase, actor="a1").allowed
    assert not engine.close(actor="a1").allowed  # review open
    engine.complete_step("review", actor="a1")
    assert engine.close(actor="a1").allowed
    with pytest.raises(CaseError, match="closed"):
        engine.add_note("late", actor="a1")


def test_back_dated_note_keeps_both_times(store, small_playbook):
    engine = open_case(store, small_playbook)
    engine.clock.advance(30 * MINUTE)
    e = engine.add_note("seen earlier", actor="a1", event_time=T0 + 5 * MINUTE)
    assert e.record_time - e.event_time == 25 * MINUTE


def test_replay_equals_live_state_and_reopen(tmp_path, small_playbook):
    from incman.core.store import EventStore

    path = tmp_path / "c.sqlite"
    with EventStore(path) as s:
        engine = CaseEngine.open(s, VirtualClock(T0), "c1", title="t", actor="a1", playbook=small_playbook, gate="soft")
        to_containment(engine)
        engine.request_transition(Phase.ERADICATION, actor="a1")
        live = engine.state
    with EventStore(path) as s:
        reopened = CaseEngine(s, VirtualClock(T0 + 10 * MINUTE), "c1", small_playbook)
        assert reopened.state == live
        assert reopened.state.gate_warnings == 1


def test_replay_flags_forged_hard_gate_bypass(store, small_playbook):
    engine = open_case(store, small_playbook, gate="hard")
    engine.request_transition(Phase.TRIAGE, actor="a1")
    # Write straight to the store, around the engine: triage-a is still open.
    store.append("case-t", "phase_changed", "a1", {"from": "triage", "to": "containment"}, record_time=T0)
    state = replay("case-t", store.events("case-t"), small_playbook)
    assert state.gate_violations == [2]


def test_replay_rejects_a_different_playbook(store, small_playbook, tmp_path):
    open_case(store, small_playbook)
    other = tmp_path / "other.yaml"
    other.write_bytes((FIXTURES / "playbooks" / "small.yaml").read_bytes() + b"\n# changed\n")
    with pytest.raises(ReplayError):
        replay("case-t", store.events("case-t"), load_playbook(other))
