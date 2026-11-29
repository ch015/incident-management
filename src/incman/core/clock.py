"""Virtual clock (DESIGN.md §9.2). All simulated times come from here."""

from __future__ import annotations

SECOND = 1_000
MINUTE = 60 * SECOND
HOUR = 60 * MINUTE


class ClockError(ValueError):
    pass


class VirtualClock:
    """Monotonic clock in integer epoch milliseconds that only moves when told to."""

    def __init__(self, start_ms: int) -> None:
        if not isinstance(start_ms, int) or isinstance(start_ms, bool) or start_ms < 0:
            raise ClockError("start_ms must be a non-negative integer")
        self._now = start_ms

    def now(self) -> int:
        return self._now

    def advance(self, delta_ms: int) -> int:
        if not isinstance(delta_ms, int) or isinstance(delta_ms, bool) or delta_ms < 0:
            raise ClockError("delta_ms must be a non-negative integer")
        self._now += delta_ms
        return self._now

    def advance_to(self, t_ms: int) -> int:
        if t_ms < self._now:
            raise ClockError("the virtual clock cannot move backwards")
        self._now = t_ms
        return self._now
