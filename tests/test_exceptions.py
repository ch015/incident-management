"""RQ4 exception registry and E0/E1/E2 simulation (DESIGN.md §5.6, §6.5, §7.2)."""

from __future__ import annotations

import pytest

from incman.core.clock import VirtualClock
from incman.core.store import EventStore
from incman.core.verify import verify_records
from incman.exceptions.registry import Registry, RegistryError, scan
from incman.exceptions.sim import DAY, ExceptionParams, metrics_from_log, simulate, sweep

POP = [{"id": "x1", "text": "keep legacy protocol", "expiry_days": 10}, {"id": "x2", "text": "delay patch", "expiry_days": 40}]


def test_registry_invariants():
    clock = VirtualClock(0)
    with EventStore(":memory:") as store:
        reg = Registry(store, clock, "ex")
        reg.request("x", requester="owner", scope="s", reason="r")
        with pytest.raises(RegistryError):
            reg.approve("x", approver="OWNER", expires_at=DAY, rationale="self approval")
        with pytest.raises(RegistryError):
            reg.approve("x", approver="approver", expires_at=0, rationale="no expiry")
        reg.approve("x", approver="approver", expires_at=10 * DAY, rationale="ok")
        clock.advance_to(12 * DAY)
        reg.mark_expired("x", actor="audit")
        clock.advance_to(15 * DAY)
        reg.revalidate("x", approver="approver", outcome="close", new_expires_at=None, rationale="done")
        events = store.events("ex")
        assert verify_records("ex", store.raw_records("ex")).ok
    m = metrics_from_log(events, 365 * DAY)
    assert m["overdue_exposure_days"] == pytest.approx(5.0)
    assert m["time_to_revalidation_median_days"] == pytest.approx(5.0)
    assert scan(events)["x"].cycles[0].outcome == "close"


def test_e1_and_e2_never_expose_more_than_e0_and_e2_suspends():
    params = ExceptionParams(check_days=30, approver_days=2, p_renew=0.5)
    for k in range(10):
        m0, _ = simulate(POP, "E0", params, f"t/{k}")
        m1, _ = simulate(POP, "E1", params, f"t/{k}")
        m2, _ = simulate(POP, "E2", params, f"t/{k}")
        assert m1["overdue_exposure_days"] <= m0["overdue_exposure_days"] + 1e-9
        assert m2["uncontrolled_overdue_exposure_days"] == 0
        assert m2["overdue_exposure_days"] == pytest.approx(m1["overdue_exposure_days"])


def test_simulation_is_deterministic_and_logged():
    a, ev_a = simulate(POP, "E0", ExceptionParams(), "seed/1", keep_log=True)
    b, ev_b = simulate(POP, "E0", ExceptionParams(), "seed/1", keep_log=True)
    assert a == b and [e.hash for e in ev_a] == [e.hash for e in ev_b]
    assert {e.type for e in ev_a} >= {"exception_requested", "exception_approved", "exception_expired", "revalidation_requested", "exception_revalidated"}


def test_sweep_reports_each_grid_point():
    res = sweep(POP, approver_days=[1.0], check_days=[7.0, 90.0], reps=5, seed="s")
    assert len(res["grid"]) == 2
    long_check = res["grid"][1]
    assert long_check["median_by_condition"]["E0"]["overdue_exposure_days"] > long_check["median_by_condition"]["E1"]["overdue_exposure_days"]
