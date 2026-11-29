"""The six lifecycle phases (DESIGN.md §5.2) and transition rules.

Forward moves go one phase at a time. Backward moves (e.g. back to
containment after re-infection) are allowed at any time and are counted as
phase regressions (DESIGN.md §6.2). Gates apply only to forward moves and
to closing the case.
"""

from __future__ import annotations

from enum import Enum


class Phase(str, Enum):
    DETECTION = "detection"
    TRIAGE = "triage"
    CONTAINMENT = "containment"
    ERADICATION = "eradication"
    RECOVERY = "recovery"
    POST_INCIDENT = "post_incident"

    @property
    def index(self) -> int:
        return PHASES.index(self)


PHASES: tuple[Phase, ...] = tuple(Phase)


class TransitionError(ValueError):
    pass


def classify_transition(current: Phase, target: Phase) -> str:
    """Return ``"forward"`` or ``"backward"``; raise for anything else."""
    if target.index == current.index + 1:
        return "forward"
    if target.index < current.index:
        return "backward"
    if target == current:
        raise TransitionError(f"already in {current.value}")
    raise TransitionError(f"cannot skip from {current.value} to {target.value}; move one phase at a time")
