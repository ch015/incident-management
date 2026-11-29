"""Regression tests for IMPL-REVIEW I-M4: hard-gate bypass through the engine API.

(a) reopening a playbook case without its playbook;
(b) flipping a fact back so a conditional critical step leaves the gate.
"""

import pytest

from incman.case.engine import CaseEngine, CaseError
from incman.case.phases import Phase
from incman.case.state import ReplayError, replay
from incman.core.clock import VirtualClock
from incman.playbook.model import parse_playbook

from .conftest import T0, open_case


def test_reopen_without_playbook_is_refused(store, small_playbook):
    e = open_case(store, small_playbook, gate="hard")
    e.request_transition(Phase.TRIAGE, actor="a1")
    with pytest.raises(CaseError, match="playbook"):
        CaseEngine(store, VirtualClock(T0), "case-t")
    with pytest.raises(ReplayError):
        replay("case-t", store.events("case-t"))


def test_reopen_with_other_playbook_is_refused(store, small_playbook):
    open_case(store, small_playbook, gate="hard")
    other = parse_playbook({**_as_dict(small_playbook), "id": "pb-other"})
    with pytest.raises((CaseError, ReplayError)):
        CaseEngine(store, VirtualClock(T0), "case-t", other)


def _as_dict(pb):
    return {
        "format": "incman-playbook/v0",
        "id": pb.id,
        "name": pb.name,
        "version": pb.version,
        "steps": [{"id": s.id, "name": s.name, "phase": s.phase.value, "weight": s.weight} for s in pb.steps],
    }


def test_flipping_a_fact_back_keeps_the_step_gated(store, small_playbook):
    e = open_case(store, small_playbook, gate="hard")
    e.request_transition(Phase.TRIAGE, actor="a1")
    e.complete_step("triage-a", actor="a1")
    e.request_transition(Phase.CONTAINMENT, actor="a1")
    e.complete_step("contain-a", actor="a1")
    e.set_fact("backup", True, actor="a1")
    assert e.request_transition(Phase.ERADICATION, actor="a1").unresolved == ("contain-c",)
    e.set_fact("backup", False, actor="a1")
    result = e.request_transition(Phase.ERADICATION, actor="a1")
    assert not result.allowed and result.unresolved == ("contain-c",)
    # Still resolvable: the step stays completable once it has applied.
    e.complete_step("contain-c", actor="a1")
    assert e.request_transition(Phase.ERADICATION, actor="a1").allowed
    assert replay("case-t", store.events("case-t"), small_playbook).gate_violations == []
