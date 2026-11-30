"""Review v0.2: V-m6 (H5 estimator = reduction of the median Overdue Exposure)."""

from __future__ import annotations

import statistics

from incman.exceptions.sim import CONDITIONS, ExceptionParams, simulate, sweep

POP = [{"id": f"x{i}", "text": "t", "expiry_days": 5 + 7 * i} for i in range(6)]


def test_reduction_is_one_minus_ratio_of_medians():
    res = sweep(POP, approver_days=[3.0], check_days=[30.0], reps=9, seed="s")
    point = res["grid"][0]
    per = {c: [simulate(POP, c, ExceptionParams(approver_days=3.0, check_days=30.0), f"s/a3.0/c30.0/k{k}")[0]["overdue_exposure_days"] for k in range(9)] for c in CONDITIONS}
    expected = 1 - statistics.median(per["E1"]) / statistics.median(per["E0"])
    assert abs(point["e1_vs_e0_reduction_median"] - expected) < 1e-9
    assert point["estimator"] == "1 - median(E1) / median(E0)"
