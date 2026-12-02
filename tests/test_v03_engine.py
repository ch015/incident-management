"""v0.3 engine additions: step assignment, skip requests, store transactions and incremental reads."""

from __future__ import annotations

import pytest

from incman.case.engine import CaseEngine, CaseError
from incman.case.state import replay
from incman.core.clock import VirtualClock
from incman.core.event import build_event, genesis_hash
from incman.core.store import EventStore
from incman.playbook.model import parse_playbook

PB = parse_playbook({
    "format": "incman-playbook/v0", "id": "p", "name": "p",
    "steps": [{"id": "s", "name": "s", "phase": "triage", "weight": 9}, {"id": "t", "name": "t", "phase": "triage", "weight": 3, "guidance": ["do it"]}],
    "references": ["NIST SP 800-61r3"], "tags": ["x"],
})


@pytest.fixture
def engine(tmp_path):
    store = EventStore(tmp_path / "e.sqlite")
    eng = CaseEngine.open(store, VirtualClock(1000), "c", title="t", actor="a", playbook=PB)
    yield eng
    store.close()


def test_playbook_display_fields():
    assert PB.step("t").guidance == ("do it",) and PB.references == ("NIST SP 800-61r3",) and PB.tags == ("x",)


def test_skip_request_approve(engine):
    req = engine.request_skip("s", actor="a", reason="n/a here")
    with pytest.raises(CaseError, match="already has an open skip request"):
        engine.request_skip("s", actor="a", reason="again")
    with pytest.raises(CaseError, match="no open skip request"):
        engine.skip_step("s", actor="x", reason="r", approved_by="b", request_seq=req.seq)
    engine.skip_step("s", actor="a", reason="n/a here", approved_by="b", request_seq=req.seq)
    state = replay("c", engine.store.events("c"), PB)
    assert state.skipped["s"]["approved_by"] == "b" and state.skip_requests == {} and not state.violations


def test_skip_reject_and_assign(engine):
    engine.request_skip("s", actor="a", reason="r")
    with pytest.raises(CaseError, match="own skip request"):
        engine.reject_skip("s", actor="a", reason="no")
    engine.reject_skip("s", actor="b", reason="no")
    engine.assign_step("s", "b", actor="a")
    engine.complete_step("s", actor="b")
    with pytest.raises(CaseError):
        engine.assign_step("s", "c", actor="a")
    state = replay("c", engine.store.events("c"), PB)
    assert state.step_assignees == {"s": "b"} and "s" in state.completed and not state.violations


def _log(*items):
    events, prev = [], genesis_hash("c")
    for type_, actor, payload in items:
        e = build_event(seq=len(events), case_id="c", type=type_, actor=actor, event_time=1, record_time=1, payload=payload, prev_hash=prev)
        prev = e.hash
        events.append(e)
    return events


OPEN = ("case_opened", "a", {"title": "t", "gate": "soft", "playbook_id": "p", "playbook_sha256": PB.sha256})


def test_reducer_flags_forged_links():
    skipped = {"step_id": "s", "step_phase": "triage", "weight": 9, "reason": "r", "approved_by": "c", "request_seq": 1}
    log = _log(OPEN, ("skip_requested", "a", {"step_id": "s", "reason": "r"}), ("step_skipped", "b", skipped))
    assert replay("c", log, PB).violations == [(2, "skip_request_mismatch")]
    log = _log(OPEN, ("skip_requested", "a", {"step_id": "s", "reason": "r"}), ("skip_rejected", "a", {"step_id": "s", "request_seq": 1, "reason": "x"}))
    assert replay("c", log, PB).violations == [(2, "skip_without_approval")]
    log = _log(OPEN, ("step_completed", "a", {"step_id": "s"}), ("step_assigned", "a", {"step_id": "s", "assignee": "b"}))
    assert replay("c", log, PB).violations[-1] == (2, "assign_resolved_step")


def test_transaction_rolls_back(tmp_path):
    store = EventStore(tmp_path / "t.sqlite")
    store.append("c", "note_added", "a", {"text": "1"}, record_time=1)
    with pytest.raises(RuntimeError):
        with store.transaction():
            store.append("c", "note_added", "a", {"text": "2"}, record_time=2)
            raise RuntimeError("boom")
    assert [e.seq for e in store.events("c")] == [0]
    with store.transaction():
        store.append("c", "note_added", "a", {"text": "2"}, record_time=2)
        store.append("c", "note_added", "a", {"text": "3"}, record_time=3)
    assert [e.payload["text"] for e in store.events_after("c", 0)] == ["2", "3"]
    store.close()
