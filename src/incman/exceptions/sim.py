"""RQ4 simulation: E0 manual tracking vs E1 audit + revalidation request vs E2 E1 + auto-suspend.

T2 mechanical model (DESIGN.md §7.1): the conclusion holds only inside the
swept parameter ranges. Every exception has an expiry in every condition
(§5.6 invariant); conditions differ only in how expiry is enforced.

Population: the exception requests ``Xc_s`` of the scenario variants. In one
replication each request gets a request day (uniform over the first 90 days),
an approval delay, and a renewal decision at revalidation; draws are keyed by
(replication, exception) so E0, E1 and E2 share them (paired).

* E0: the owner checks the list every ``check_days`` (random phase); an
  expired exception is found at the first check after expiry, then a
  revalidation is requested.
* E1: the audit job requests revalidation at expiry.
* E2: as E1, and the exception is suspended at expiry (control restored).

The approver answers a revalidation request after a lognormal delay (median
``approver_days``). Outcome: renew with probability ``p_renew`` (new expiry of
the same length), else close. The observation window is 365 days.

Metrics come from the registry log via ``registry.scan`` (§6.5): Overdue
Exposure (exception-days, sum over cycles of max(0, min(v, T_end) - e)),
Time-to-Revalidation, Overdue Exception Rate (daily), Audit Trail
Completeness, and Uncontrolled Overdue Exposure (overdue days not covered by
a suspension; this project's addition for E2, because Overdue Exposure as
defined counts until revalidation and so is the same for E1 and E2).
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass
from typing import Any

from ..core.clock import VirtualClock
from ..core.seeds import component_rng
from ..core.store import EventStore
from .registry import Registry, scan

DAY = 86_400_000
T_END_DAYS = 365
CONDITIONS = ("E0", "E1", "E2")


@dataclass(frozen=True)
class ExceptionParams:
    approver_days: float = 3.0
    approver_sigma: float = 0.8
    check_days: float = 30.0
    approve_delay_days: float = 1.0
    p_renew: float = 0.5
    request_window_days: int = 90


def _lognormal_ms(rng, median_days: float, sigma: float) -> int:
    return max(60_000, int(round(rng.lognormvariate(math.log(median_days), sigma) * DAY)))


def simulate(population: list[dict[str, Any]], condition: str, params: ExceptionParams, rep_key: str, keep_log: bool = False):
    """One replication. Returns (metrics, events if keep_log)."""
    clock = VirtualClock(0)
    store = EventStore(":memory:")
    reg = Registry(store, clock, f"exceptions-{condition}-{rep_key}")
    t_end = T_END_DAYS * DAY
    # Pre-draw everything per exception (shared across conditions).
    plans = []
    for x in population:
        r = component_rng(rep_key, f"exc/{x['id']}")
        req = int(r.random() * params.request_window_days * DAY)
        appr = req + _lognormal_ms(r, params.approve_delay_days, 0.5)
        plans.append({"x": x, "req": req, "appr": appr, "rng_key": f"{rep_key}/{x['id']}", "length": x["expiry_days"] * DAY})
    phase = int(component_rng(rep_key, "check-phase").random() * params.check_days * DAY)
    agenda: list[tuple[int, int, str, str]] = []  # time, order, kind, xid
    for i, p in enumerate(plans):
        agenda.append((p["req"], i, "request", p["x"]["id"]))
    by_id = {p["x"]["id"]: p for p in plans}
    order = len(agenda)
    renew_count: dict[str, int] = {}
    pending_answer: set[str] = set()

    def push(t: int, kind: str, xid: str) -> None:
        nonlocal order
        order += 1
        agenda.append((t, order, kind, xid))

    def ask(xid: str) -> None:
        if xid in pending_answer:
            return
        pending_answer.add(xid)
        n = renew_count.get(xid, 0)
        r = component_rng(by_id[xid]["rng_key"], f"answer/{n}")
        push(clock.now() + _lognormal_ms(r, params.approver_days, params.approver_sigma), "answer", xid)

    if condition == "E0":
        t = phase
        while t <= t_end:
            push(t, "check", "*")
            t += int(params.check_days * DAY)
    while agenda:
        agenda.sort()
        t, _, kind, xid = agenda.pop(0)
        if t > t_end:
            break
        clock.advance_to(max(clock.now(), t))
        if kind == "request":
            p = by_id[xid]
            reg.request(xid, requester="owner-1", scope=p["x"]["text"], reason="business need (synthetic)")
            push(p["appr"], "approve", xid)
        elif kind == "approve":
            p = by_id[xid]
            reg.approve(xid, approver="risk-approver-1", expires_at=clock.now() + p["length"], rationale="accepted with expiry")
            push(clock.now() + p["length"], "expire", xid)
        elif kind == "expire":
            cycle = reg.items[xid].cycles[-1]
            if cycle.revalidated_at is not None or cycle.expires_at != t:
                continue
            if condition in ("E1", "E2"):
                reg.mark_expired(xid, actor="expiry-audit")
                if condition == "E2":
                    reg.suspend(xid, actor="expiry-audit")
                ask(xid)
        elif kind == "check":
            for x_id, rec in sorted(reg.items.items()):
                c = rec.cycles[-1] if rec.cycles else None
                if c is not None and c.expires_at <= clock.now() and c.discovered_at is None and c.revalidated_at is None:
                    reg.mark_expired(x_id, actor="owner-1")
                    ask(x_id)
        elif kind == "answer":
            p = by_id[xid]
            n = renew_count.get(xid, 0)
            r = component_rng(p["rng_key"], f"renew/{n}")
            renew = r.random() < params.p_renew
            pending_answer.discard(xid)
            if renew:
                renew_count[xid] = n + 1
                reg.revalidate(xid, approver="risk-approver-1", outcome="renew", new_expires_at=clock.now() + p["length"], rationale="still needed")
                push(clock.now() + p["length"], "expire", xid)
            else:
                reg.revalidate(xid, approver="risk-approver-1", outcome="close", new_expires_at=None, rationale="no longer needed")
    events = store.events(reg.log_id)
    store.close()
    return metrics_from_log(events, t_end), (events if keep_log else None)


def metrics_from_log(events, t_end: int) -> dict[str, Any]:
    items = scan(events)
    exposure = uncontrolled = 0
    ttr: list[int] = []
    cycles = []
    for x in items.values():
        for c in x.cycles:
            if c.expires_at >= t_end:
                continue
            end = min(c.revalidated_at if c.revalidated_at is not None else t_end, t_end)
            over = max(0, end - c.expires_at)
            exposure += over
            ctrl_end = min(end, c.suspended_at) if c.suspended_at is not None else end
            uncontrolled += max(0, ctrl_end - c.expires_at)
            ttr.append((c.revalidated_at if c.revalidated_at is not None else t_end) - c.expires_at)
            cycles.append(c)
    days = T_END_DAYS
    rates = []
    for d in range(days):
        theta = d * DAY + DAY // 2
        valid = [x for x in items.values() if x.approved_at is not None and x.approved_at <= theta]
        overdue = sum(1 for x in valid for c in x.cycles if c.expires_at < theta < (c.revalidated_at if c.revalidated_at is not None else math.inf))
        if valid:
            rates.append(overdue / len(valid))
    return {
        "exceptions": len(items),
        "cycles_expired": len(cycles),
        "overdue_exposure_days": exposure / DAY,
        "uncontrolled_overdue_exposure_days": uncontrolled / DAY,
        "time_to_revalidation_median_days": (statistics.median(ttr) / DAY) if ttr else None,
        "overdue_exception_rate": sum(rates) / len(rates) if rates else None,
        "audit_trail_completeness": sum(x.audit_complete for x in items.values()) / len(items) if items else None,
    }


def sweep(
    population: list[dict[str, Any]],
    *,
    approver_days: list[float],
    check_days: list[float],
    reps: int,
    seed: str,
    base: ExceptionParams | None = None,
    sesoi: float = 0.5,
    deadline: float | None = None,
) -> dict[str, Any]:
    """Grid over approver delay x manual check period; H5 per grid point (§2.1).

    ``deadline`` is a ``time.perf_counter()`` value; the sweep stops before the
    next grid point once it has passed and reports ``stopped``.
    """
    import time

    base = base or ExceptionParams()
    points = []
    stopped = None
    planned = len(approver_days) * len(check_days)
    for a in approver_days:
        for c in check_days:
            if deadline is not None and time.perf_counter() > deadline:
                stopped = f"time cap: {len(points)} of {planned} grid points done"
                break
            params = ExceptionParams(**{**base.__dict__, "approver_days": a, "check_days": c})
            per = {cond: [] for cond in CONDITIONS}
            for k in range(reps):
                key = f"{seed}/a{a}/c{c}/k{k}"
                for cond in CONDITIONS:
                    m, _ = simulate(population, cond, params, key)
                    per[cond].append(m)
            e0 = [m["overdue_exposure_days"] for m in per["E0"]]
            e1 = [m["overdue_exposure_days"] for m in per["E1"]]
            # H5 estimator (DESIGN §2.1, review V-m6): reduction of the median Overdue
            # Exposure, 1 - median(E1) / median(E0); CI by a paired bootstrap over
            # replications (E0 and E1 of one replication share their draws).
            point_est = _median_reduction(e0, e1)
            ci = _paired_bootstrap_ci(e0, e1, seed=hash_seed(f"{seed}/boot/{a}/{c}"))
            summary = {}
            for cond in CONDITIONS:
                ms = per[cond]
                summary[cond] = {
                    key: statistics.median([m[key] for m in ms if m[key] is not None]) if any(m[key] is not None for m in ms) else None
                    for key in ("overdue_exposure_days", "uncontrolled_overdue_exposure_days", "time_to_revalidation_median_days", "overdue_exception_rate", "audit_trail_completeness")
                }
            points.append(
                {
                    "approver_days": a,
                    "check_days": c,
                    "reps": reps,
                    "median_by_condition": summary,
                    "estimator": "1 - median(E1) / median(E0)",
                    "e1_vs_e0_reduction_median": point_est,
                    "e1_vs_e0_reduction_ci95": ci,
                    "h5_holds_at_point": ci is not None and ci[0] >= sesoi,
                }
            )
        if stopped:
            break
    return {
        "population_exceptions": len(population),
        "grid": points,
        "grid_points_planned": planned,
        "stopped": stopped,
        "h5_holds_everywhere": bool(points) and not stopped and all(p["h5_holds_at_point"] for p in points),
        "sesoi_reduction": sesoi,
    }


def _median_reduction(e0: list[float], e1: list[float]) -> float:
    m0 = statistics.median(e0)
    return 0.0 if m0 <= 0 else 1 - statistics.median(e1) / m0


def _paired_bootstrap_ci(e0: list[float], e1: list[float], seed: int, reps: int = 2000) -> list[float] | None:
    import random

    if len(e0) < 2:
        return None
    rng = random.Random(seed)
    n = len(e0)
    boots = []
    for _ in range(reps):
        idx = [rng.randrange(n) for _ in range(n)]
        boots.append(_median_reduction([e0[i] for i in idx], [e1[i] for i in idx]))
    boots.sort()
    return [float(boots[int(0.025 * reps)]), float(boots[int(0.975 * reps) - 1])]


def hash_seed(text: str) -> int:
    from ..core.seeds import derive_seed

    return derive_seed(text, "bootstrap")
