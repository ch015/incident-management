"""Review v0.2: V-M1 (CI inconsistent with p under ties), V-m15 (grid endpoints)."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from incman.scoring.stats import sign_flip_test, two_sided_p

ALPHA = 0.05


def test_ties_ci_never_excludes_zero_when_p_is_large():
    res = sign_flip_test({**{f"f{i}": 0.0 for i in range(9)}, "f9": 4.9}, direction="greater")
    assert res["p_one_sided"] == 0.5
    ci = res["ci95"]
    assert ci is None or ci[0] <= 0.0 <= ci[1]


@given(st.lists(st.integers(-3, 3), min_size=6, max_size=8))
def test_ci_and_two_sided_p_agree_on_zero(values):
    fam = {f"f{i}": v / 2 for i, v in enumerate(values)}
    res = sign_flip_test(fam, direction="greater")
    ci = res["ci95"]
    p2 = two_sided_p(list(fam.values()), 0.0)
    if ci is not None:
        assert (ci[0] <= 0.0 <= ci[1]) == (p2 > ALPHA)


def test_ci_endpoints_are_exact_inversion_points():
    fam = {f"f{i}": -1.0 - i / 10 for i in range(10)}
    lo, hi = sign_flip_test(fam, direction="less")["ci95"]
    vals = list(fam.values())
    eps = 1e-7
    assert two_sided_p(vals, lo + eps) > ALPHA and two_sided_p(vals, lo - eps) <= ALPHA
    assert two_sided_p(vals, hi - eps) > ALPHA and two_sided_p(vals, hi + eps) <= ALPHA
