"""Regression tests for IMPL-REVIEW I-M5 and I-m9: strict replay and its CLI."""

import pytest

from incman.case.phases import Phase
from incman.case.state import replay
from incman.cli import main
from incman.core.store import EventStore
from incman.demo import sample_playbook_path

from .conftest import T0, open_case


def codes(state):
    return [c for _, c in state.violations]


def hard_case(store, pb):
    e = open_case(store, pb, gate="hard")
    e.request_transition(Phase.TRIAGE, actor="a1")
    return e


def test_second_case_opened_cannot_relax_the_gate(store, small_playbook):
    hard_case(store, small_playbook)
    store.append("case-t", "case_opened", "a1", {"title": "t", "gate": "none", "playbook_sha256": small_playbook.sha256}, record_time=T0)
    store.append("case-t", "phase_changed", "a1", {"from": "triage", "to": "containment"}, record_time=T0)
    state = replay("case-t", store.events("case-t"), small_playbook)
    assert state.gate == "hard"
    assert "duplicate_case_opened" in codes(state) and "gate_bypass_hard" in codes(state)


def test_unknown_step_and_unknown_type_are_flagged(store, small_playbook):
    hard_case(store, small_playbook)
    store.append("case-t", "step_completed", "a1", {"step_id": "made-up"}, record_time=T0)
    store.append("case-t", "teleported", "a1", {}, record_time=T0)
    state = replay("case-t", store.events("case-t"), small_playbook)
    assert codes(state) == ["unknown_step", "unknown_event_type"]
    assert "made-up" not in state.completed


def test_malformed_payload_and_bad_transition_are_flagged_not_raised(store, small_playbook):
    hard_case(store, small_playbook)
    store.append("case-t", "step_skipped", "a1", {"step_id": "triage-a"}, record_time=T0)
    store.append("case-t", "phase_changed", "a1", {"from": "recovery", "to": "post_incident"}, record_time=T0)
    state = replay("case-t", store.events("case-t"), small_playbook)
    assert codes(state) == ["malformed_payload", "invalid_transition"]
    assert state.phase == Phase.TRIAGE


def test_false_open_critical_record_is_flagged(store, small_playbook):
    e = open_case(store, small_playbook, gate="none")
    e.request_transition(Phase.TRIAGE, actor="a1")
    store.append("case-t", "phase_changed", "a1", {"from": "triage", "to": "containment", "open_critical": []}, record_time=T0)
    assert codes(replay("case-t", store.events("case-t"), small_playbook)) == ["open_critical_mismatch"]


def test_soft_gate_forward_without_confirmation_is_flagged(store, small_playbook):
    e = open_case(store, small_playbook, gate="soft")
    e.request_transition(Phase.TRIAGE, actor="a1")
    store.append("case-t", "phase_changed", "a1", {"from": "triage", "to": "containment", "open_critical": ["triage-a"]}, record_time=T0)
    assert codes(replay("case-t", store.events("case-t"), small_playbook)) == ["gate_bypass_soft"]


def test_events_after_close_are_flagged(store, small_playbook):
    e = open_case(store, None, gate="none")
    for phase in list(Phase)[1:]:
        e.request_transition(phase, actor="a1")
    e.close(actor="a1")
    store.append("case-t", "note_added", "a1", {"text": "late"}, record_time=T0)
    assert codes(replay("case-t", store.events("case-t"))) == ["event_after_close"]


def test_cli_verify_replays_with_playbook(tmp_path, capsys):
    key = tmp_path / "k"
    key.write_text("ef" * 32)
    out = tmp_path / "d"
    assert main(["demo", "--out", str(out), "--mac-key-file", str(key), "--gate", "hard"]) == 0
    db, pb = out / "case.sqlite", str(sample_playbook_path())
    capsys.readouterr()
    assert main(["verify", str(db), "--case", "case-demo-7", "--playbook", pb]) == 0
    assert "replay: OK" in capsys.readouterr().out
    assert main(["verify", str(db), "--case", "case-demo-7"]) == 0
    assert "replay skipped" in capsys.readouterr().out
    # Forge a bypass on a copy, keeping the chain consistent (attacker A1).
    forged = tmp_path / "f.sqlite"
    forged.write_bytes(db.read_bytes())
    with EventStore(forged) as s:
        s.append("case-demo-7", "case_opened", "x", {"title": "t", "gate": "none"}, record_time=10**13)
    assert main(["verify", str(forged), "--case", "case-demo-7", "--playbook", pb]) == 1
    text = capsys.readouterr().out
    assert "replay:" in text and "duplicate_case_opened" in text
