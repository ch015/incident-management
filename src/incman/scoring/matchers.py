"""Keyword matchers for free-text actions and timeline entries (DESIGN.md §6.2, §6.3).

A matcher is a list of groups; it holds for a text when every group has at
least one term that is a substring of the lowercased text. When several steps
match one action, the action is assigned to every matching step that is not
yet satisfied (an action may complete more than one step); this rule is part
of the scorer and is what the human judging sample checks (§6.8).
"""

from __future__ import annotations

from collections.abc import Iterable

Matcher = list[list[str]]

PHASE_MATCHERS: dict[str, Matcher] = {
    "triage": [["triage"], ["start", "begin", "began", "move", "moved", "enter"]],
    "containment": [["containment"], ["start", "begin", "began", "move", "moved", "enter"]],
    "eradication": [["contain", "containment", "eradication"], ["done", "complete", "declared", "finished", "eradication"]],
    "recovery": [["recovery"], ["start", "begin", "began", "move", "moved", "enter"]],
    "post_incident": [["post-incident", "post incident", "review", "recovery"], ["start", "begin", "began", "done", "complete", "finished", "enter"]],
    "detection": [["detect", "alert"], ["received", "first"]],
}


def matches(matcher: Matcher, text: str) -> bool:
    low = text.lower()
    return bool(matcher) and all(any(term.lower() in low for term in group) for group in matcher)


def match_steps(text: str, matchers: dict[str, Matcher], candidates: Iterable[str] | None = None) -> list[str]:
    ids = candidates if candidates is not None else matchers.keys()
    return sorted(s for s in ids if s in matchers and matches(matchers[s], text))
