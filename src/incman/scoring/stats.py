"""Statistics (DESIGN.md §6.7). Pure Python, seeded where random.

* ``variant_aggregate``: k repetitions -> one value per (variant, condition);
  rates for binary metrics, medians for continuous ones.
* ``sign_flip_test``: exact sign-flip permutation test over family means of
  paired differences (2^F assignments), one-sided in the stated direction,
  with a 95% confidence interval by test inversion.
* ``holm``: Holm step-down adjustment.
* ``kaplan_meier_median``: median time with administrative censoring.
* ``bootstrap_ci``: percentile bootstrap of the median (seeded).
"""

from __future__ import annotations

import itertools
import math
import random
import statistics
from collections import defaultdict
from collections.abc import Iterable, Sequence
from typing import Any


def _median(values: list[float]) -> float | None:
    return float(statistics.median(values)) if values else None


def variant_aggregate(runs: Iterable[dict[str, Any]], metric, binary: bool) -> dict[tuple[str, str], float]:
    groups: dict[tuple[str, str], list[float]] = defaultdict(list)
    for r in runs:
        value = metric(r)
        if value is None:
            continue
        groups[(r["variant"], r["condition"])].append(float(value))
    out = {}
    for key, values in groups.items():
        out[key] = sum(values) / len(values) if binary else statistics.median(values)
    return out


def family_paired_means(agg: dict[tuple[str, str], float], treat: str, control: str, family_of: dict[str, str], transform=None) -> dict[str, float]:
    diffs: dict[str, list[float]] = defaultdict(list)
    for (variant, cond), value in agg.items():
        if cond != treat or (variant, control) not in agg:
            continue
        a, b = value, agg[(variant, control)]
        if transform is not None:
            a, b = transform(a), transform(b)
            if a is None or b is None:
                continue
        diffs[family_of[variant]].append(a - b)
    return {f: sum(d) / len(d) for f, d in sorted(diffs.items())}


def _flip_stats(values: Sequence[float]) -> list[float]:
    n = len(values)
    return [sum(v * s for v, s in zip(values, signs)) / n for signs in itertools.product((1, -1), repeat=n)]


def sign_flip_test(family_means: dict[str, float], direction: str = "less", shift: float = 0.0) -> dict[str, Any]:
    """H0: mean family difference = shift. ``direction`` 'less' or 'greater' is the alternative."""
    values = [v - shift for v in family_means.values()]
    if not values:
        return {"families": 0, "statistic": None, "p_one_sided": None, "ci95": None}
    observed = sum(values) / len(values)
    dist = _flip_stats(values)
    tol = 1e-12
    if direction == "less":
        p = sum(1 for s in dist if s <= observed + tol) / len(dist)
    else:
        p = sum(1 for s in dist if s >= observed - tol) / len(dist)
    return {
        "families": len(values),
        "statistic": observed + shift,
        "p_one_sided": p,
        "permutations": len(dist),
        "ci95": _invert_ci(list(family_means.values())),
    }


def _one_sided(values: Sequence[float], shift: float) -> tuple[float, float]:
    """(p_less, p_greater) of the sign-flip test of H0: mean = shift, by full enumeration."""
    shifted = [v - shift for v in values]
    obs = sum(shifted) / len(shifted)
    dist = _flip_stats(shifted)
    tol = 1e-12 * (1 + abs(obs))
    return sum(1 for x in dist if x <= obs + tol) / len(dist), sum(1 for x in dist if x >= obs - tol) / len(dist)


def two_sided_p(values: Sequence[float], shift: float = 0.0) -> float:
    p_lo, p_hi = _one_sided(values, shift)
    return min(1.0, 2 * min(p_lo, p_hi))


def _invert_ci(values: list[float], alpha: float = 0.05) -> list[float] | None:
    """Exact 95% CI by test inversion: {shift : two-sided p(shift) > alpha}.

    For a sign vector s, the flipped statistic minus the observed one is
    ``(a_s - m) + shift * c_s`` with ``a_s = mean(s*v)``, ``m = mean(v)``,
    ``c_s = 1 - mean(s) >= 0``. So p_greater(shift) counts the s with
    ``t_s = (m - a_s) / c_s <= shift`` (plus the identity) and rises with the
    shift, and p_less counts ``t_s >= shift`` and falls. The accepted set is
    therefore one closed interval whose ends are order statistics of the t_s;
    no grid is involved (IMPL-REVIEW v0.2 V-M1, V-m15). Ties (families with
    a zero difference) put many t_s at 0, which makes 0 an end point. Returns
    None when too few families exist for any shift to be rejected.
    """
    n = len(values)
    if n < 2:
        return None
    total = 2 ** n
    m_sum = sum(values)
    ts = []
    identity = 0
    for signs in itertools.product((1, -1), repeat=n):
        flipped = sum(1 for x in signs if x < 0)
        diff = m_sum - sum(v * x for v, x in zip(values, signs))  # n * (m - a_s)
        if flipped == 0:
            identity += 1
            continue
        t = diff / (2 * flipped)  # (m - a_s) / c_s with c_s = 2 * flipped / n
        ts.append(0.0 if abs(t) < 1e-12 else t)
    ts.sort()
    # p_greater(shift) = (identity + #{t <= shift}) / total > alpha / 2
    k = math.floor(alpha / 2 * total) - identity + 1
    if k <= 0 or k > len(ts):
        return None
    return [ts[k - 1], ts[len(ts) - k]]


def holm(pvalues: dict[str, float | None]) -> dict[str, float | None]:
    items = sorted(((p, k) for k, p in pvalues.items() if p is not None))
    m = len(items)
    adjusted: dict[str, float | None] = {k: None for k in pvalues}
    running = 0.0
    for i, (p, k) in enumerate(items):
        running = max(running, min(1.0, (m - i) * p))
        adjusted[k] = running
    return adjusted


def kaplan_meier_median(times: list[tuple[float, bool]]) -> float | None:
    """times: (time, event_observed). Returns the smallest t with S(t) <= 0.5, or None."""
    if not times:
        return None
    data = sorted(times)
    at_risk = len(data)
    surv = 1.0
    i = 0
    while i < len(data):
        t = data[i][0]
        deaths = sum(1 for tt, e in data if tt == t and e)
        total = sum(1 for tt, _ in data if tt == t)
        if deaths:
            surv *= 1 - deaths / at_risk
            if surv <= 0.5:
                return t
        at_risk -= total
        i += total
    return None


def bootstrap_ci(values: list[float], seed: int, reps: int = 2000, stat=statistics.median) -> list[float] | None:
    if len(values) < 2:
        return None
    rng = random.Random(seed)
    n = len(values)
    boots = sorted(stat([values[rng.randrange(n)] for _ in range(n)]) for _ in range(reps))
    return [float(boots[int(0.025 * reps)]), float(boots[int(0.975 * reps) - 1])]


def log_or_none(x: float | None) -> float | None:
    return None if x is None or x <= 0 else math.log(x)


def describe(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"n": 0, "mean": None, "median": None, "p90": None}
    s = sorted(values)
    return {"n": len(s), "mean": sum(s) / len(s), "median": _median(s), "p90": float(s[max(0, math.ceil(0.9 * len(s)) - 1)])}
