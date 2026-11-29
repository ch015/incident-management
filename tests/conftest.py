from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import HealthCheck, settings

from incman.case.engine import CaseEngine
from incman.core.clock import VirtualClock
from incman.core.store import EventStore
from incman.playbook.model import Playbook, load_playbook

# Deterministic property tests: same examples on every run and machine.
settings.register_profile("ci", derandomize=True, max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
settings.load_profile("ci")

FIXTURES = Path(__file__).parent / "fixtures"
T0 = 1_767_603_600_000  # 2026-01-05T09:00:00Z


@pytest.fixture
def small_playbook() -> Playbook:
    return load_playbook(FIXTURES / "playbooks" / "small.yaml")


@pytest.fixture
def store():
    with EventStore(":memory:") as s:
        yield s


def open_case(store: EventStore, playbook: Playbook | None, gate: str = "soft", case_id: str = "case-t") -> CaseEngine:
    return CaseEngine.open(store, VirtualClock(T0), case_id, title="test", actor="a1", playbook=playbook, gate=gate)
