"""Exception registry on the hash-chained event store (DESIGN.md §5.6).

Lifecycle events, all in one registry log (its own ``case_id``):

``exception_requested`` -> ``exception_approved`` (approver other than the
requester, ``expires_at`` required: the design invariant) -> at or after
expiry, depending on the enforcement mode: ``exception_expired`` (audit
found it), ``revalidation_requested``, optionally ``exception_suspended``
(E2) -> ``exception_revalidated`` with outcome ``renew`` (new ``expires_at``)
or ``close``.

``scan`` reads a registry log back into per-exception cycles; the RQ4 metrics
are computed from those cycles only (§6.5), never from simulator state.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from ..case.state import same_person
from ..core.clock import VirtualClock
from ..core.event import Event
from ..core.store import EventStore


class RegistryError(ValueError):
    pass


@dataclass
class Cycle:
    expires_at: int
    discovered_at: int | None = None
    suspended_at: int | None = None
    revalidated_at: int | None = None
    outcome: str | None = None


@dataclass
class ExceptionRecord:
    id: str
    requested_at: int
    requester: str
    scope: str
    approved_at: int | None = None
    approver: str | None = None
    cycles: list[Cycle] = field(default_factory=list)
    audit_complete: bool = True


class Registry:
    def __init__(self, store: EventStore, clock: VirtualClock, log_id: str) -> None:
        self.store, self.clock, self.log_id = store, clock, log_id
        self.items: dict[str, ExceptionRecord] = {}

    def _emit(self, type_: str, actor: str, payload: dict[str, Any]) -> Event:
        return self.store.append(self.log_id, type_, actor, payload, record_time=self.clock.now())

    def request(self, xid: str, *, requester: str, scope: str, reason: str) -> None:
        if xid in self.items:
            raise RegistryError(f"exception {xid} exists")
        self._emit("exception_requested", requester, {"exception_id": xid, "scope": scope, "reason": reason})
        self.items[xid] = ExceptionRecord(xid, self.clock.now(), requester, scope)

    def approve(self, xid: str, *, approver: str, expires_at: int, rationale: str) -> None:
        x = self.items[xid]
        if same_person(approver, x.requester):
            raise RegistryError("approver must differ from requester")
        if expires_at <= self.clock.now():
            raise RegistryError("an exception needs an expiry in the future")
        self._emit("exception_approved", approver, {"exception_id": xid, "expires_at": expires_at, "rationale": rationale})
        x.approved_at, x.approver = self.clock.now(), approver
        x.cycles.append(Cycle(expires_at))

    def mark_expired(self, xid: str, *, actor: str) -> None:
        cycle = self.items[xid].cycles[-1]
        if cycle.discovered_at is None:
            self._emit("exception_expired", actor, {"exception_id": xid, "expires_at": cycle.expires_at})
            self._emit("revalidation_requested", actor, {"exception_id": xid, "assignee": self.items[xid].approver})
            cycle.discovered_at = self.clock.now()

    def suspend(self, xid: str, *, actor: str) -> None:
        cycle = self.items[xid].cycles[-1]
        if cycle.suspended_at is None:
            self._emit("exception_suspended", actor, {"exception_id": xid})
            cycle.suspended_at = self.clock.now()

    def revalidate(self, xid: str, *, approver: str, outcome: str, new_expires_at: int | None, rationale: str) -> None:
        if outcome not in ("renew", "close"):
            raise RegistryError("outcome must be renew or close")
        x = self.items[xid]
        cycle = x.cycles[-1]
        payload: dict[str, Any] = {"exception_id": xid, "outcome": outcome, "rationale": rationale}
        if outcome == "renew":
            if new_expires_at is None or new_expires_at <= self.clock.now():
                raise RegistryError("a renewal needs a future expiry")
            payload["expires_at"] = new_expires_at
        self._emit("exception_revalidated", approver, payload)
        cycle.revalidated_at, cycle.outcome = self.clock.now(), outcome
        if outcome == "renew":
            x.cycles.append(Cycle(new_expires_at))  # type: ignore[arg-type]


def scan(events: Sequence[Event]) -> dict[str, ExceptionRecord]:
    """Rebuild exceptions and cycles from a registry log."""
    items: dict[str, ExceptionRecord] = {}
    for e in events:
        p = e.payload
        xid = p.get("exception_id")
        if e.type == "exception_requested":
            items[xid] = ExceptionRecord(xid, e.record_time, e.actor, p.get("scope", ""))
            continue
        x = items.get(xid)
        if x is None:
            continue
        if e.type == "exception_approved":
            x.approved_at, x.approver = e.record_time, e.actor
            x.audit_complete &= bool(p.get("rationale")) and not same_person(e.actor, x.requester)
            x.cycles.append(Cycle(p["expires_at"]))
        elif e.type == "exception_expired" and x.cycles:
            x.cycles[-1].discovered_at = e.record_time
        elif e.type == "exception_suspended" and x.cycles:
            x.cycles[-1].suspended_at = e.record_time
        elif e.type == "exception_revalidated" and x.cycles:
            c = x.cycles[-1]
            c.revalidated_at, c.outcome = e.record_time, p["outcome"]
            x.audit_complete &= bool(p.get("rationale")) and bool(e.actor)
            if p["outcome"] == "renew":
                x.cycles.append(Cycle(p["expires_at"]))
    return items
