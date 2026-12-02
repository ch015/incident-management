"""v0.3 bundled playbook pack: every file is valid and usable to the end."""

from __future__ import annotations

from pathlib import Path

import pytest

from incman.case.engine import CaseEngine
from incman.case.phases import PHASES
from incman.core.clock import VirtualClock
from incman.core.store import EventStore
from incman.playbook.model import load_playbook

PACK = Path(__file__).parent.parent / "src" / "incman" / "playbooks"
FILES = sorted(PACK.glob("*.yaml"))
REQUIRED = {"phishing-account-compromise", "ransomware", "credential-compromise", "cloud-access-key-exposure", "web-shell", "insider-data-exfiltration"}


def test_pack_covers_the_required_incident_types():
    assert REQUIRED <= {p.stem for p in FILES}
    assert len(FILES) == 8


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.stem)
def test_playbook_is_complete(path, tmp_path):
    pb = load_playbook(path)
    assert pb.id == path.stem and pb.references, "file name = id; cite sources"
    assert {s.phase for s in pb.steps} == set(PHASES), "every phase has at least one step"
    assert any(s.critical and s.phase.value == "post_incident" for s in pb.steps), "a review is required"
    assert "Own wording" in path.read_text().splitlines()[0]
    # completing every applicable step in order lets a hard-gated case close
    store = EventStore(tmp_path / "c.sqlite")
    eng = CaseEngine.open(store, VirtualClock(0), "c", title="t", actor="a", playbook=pb, gate="hard")
    for phase in PHASES:
        if phase != PHASES[0]:
            assert eng.request_transition(phase, actor="a").allowed, phase
        for step in pb.topological_order():
            if step.phase == phase and eng.state.in_scope(step) and not eng.state.resolved(step.id):
                eng.complete_step(step.id, actor="a")
    assert eng.close(actor="a").allowed
    store.close()
