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


def _invert_ci(values: list[float], alpha: float = 0.05, grid: int = 801) -> list[float] | None:
    """Two-sided CI: shifts not rejected at alpha (two-sided p = 2 * min one-sided)."""
    if len(values) < 2 or 2 / 2 ** len(values) > alpha:
        return None  # too few families: no shift can be rejected, the interval is unbounded
    lo, hi = min(values), max(values)
    span = (hi - lo) or abs(hi) or 1.0
    kept = []
    for i in range(grid):
        delta = lo - span + (3 * span) * i / (grid - 1)
        shifted = [v - delta for v in values]
        obs = sum(shifted) / len(shifted)
        dist = _flip_stats(shifted)
        p_lo = sum(1 for s in dist if s <= obs + 1e-12) / len(dist)
        p_hi = sum(1 for s in dist if s >= obs - 1e-12) / len(dist)
        if min(1.0, 2 * min(p_lo, p_hi)) > alpha:
            kept.append(delta)
    return [min(kept), max(kept)] if kept else None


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
