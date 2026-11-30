"""Keyword matchers for free-text actions and timeline entries (DESIGN.md §6.2, §6.3).

A matcher is a list of groups; it holds for a text when every group has at
least one term that is a substring of the lowercased text. When several steps
match one action, the action is assigned to every matching step that is not
yet satisfied (an action may complete more than one step); this rule is part
of the scorer and is what the human judging sample checks (§6.8).
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

import yaml

Matcher = list[list[str]]

PHASE_MATCHERS_PATH = Path(__file__).resolve().parents[3] / "specs" / "matchers" / "phases.yaml"


def load_phase_matchers(path: Path = PHASE_MATCHERS_PATH) -> dict[str, Matcher]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if data.get("format") != "incman-phase-matchers/v0":
        raise ValueError(f"{path}: unknown phase matcher format")
    return data["phases"]


# Kept in specs/ with the other matchers and hashed into every template (review V-m4).
PHASE_MATCHERS: dict[str, Matcher] = load_phase_matchers()


def matches(matcher: Matcher, text: str) -> bool:
    low = text.lower()
    return bool(matcher) and all(any(term.lower() in low for term in group) for group in matcher)


def match_steps(text: str, matchers: dict[str, Matcher], candidates: Iterable[str] | None = None) -> list[str]:
    ids = candidates if candidates is not None else matchers.keys()
    return sorted(s for s in ids if s in matchers and matches(matchers[s], text))
