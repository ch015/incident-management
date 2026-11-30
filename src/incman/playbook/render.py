"""Renderers for the experiment conditions (DESIGN.md §7.2).

All three formats come from the same playbook YAML and carry the same
information: every step's name, phase, importance and condition. They differ
in form only:

* ``narrative`` (B0): Markdown prose, one paragraph per phase, no step IDs.
* ``checklist`` (B1, C2): a flat checkbox list grouped by phase, no IDs and no
  predecessor edges (the list order is a topological order).
* ``structured`` (C1, C3): the step graph with IDs, predecessors and conditions;
  the engine enforces the gate on it.

Predecessor information is in the narrative ("after ...") and the structured
form, and in the checklist only as list order. That is the designed difference
between a list and a graph (§7.2 content equivalence covers steps, importance
and conditions).
"""

from __future__ import annotations

from ..case.phases import Phase
from .model import Playbook, Step

IMPORTANCE = {9: "critical", 3: "important", 1: "routine"}
PHASE_TITLES = {
    Phase.DETECTION: "Detection",
    Phase.TRIAGE: "Triage",
    Phase.CONTAINMENT: "Containment",
    Phase.ERADICATION: "Eradication",
    Phase.RECOVERY: "Recovery",
    Phase.POST_INCIDENT: "Post-incident review",
}


def ordered_steps(playbook: Playbook) -> list[Step]:
    """Steps grouped by phase, topological order inside each phase."""
    topo = playbook.topological_order()
    return [s for phase in Phase for s in topo if s.phase == phase]


def _condition(step: Step) -> str:
    if step.when is None:
        return ""
    value = "true" if step.when.equals is True else ("false" if step.when.equals is False else str(step.when.equals))
    return f"{step.when.fact.replace('_', ' ')} is {value}"


def _lower_first(text: str) -> str:
    return text[:1].lower() + text[1:]


def render_narrative(playbook: Playbook) -> str:
    names = {s.id: s.name for s in playbook.steps}
    lines = [f"# {playbook.name}", "", playbook.description.strip(), ""]
    for phase in Phase:
        steps = [s for s in ordered_steps(playbook) if s.phase == phase]
        if not steps:
            continue
        sentences = []
        for s in steps:
            sentence = _lower_first(s.name)
            if s.after:
                sentence = f"after you {', '.join(_lower_first(names[a]) for a in s.after)}, {sentence}"
            if s.when is not None:
                sentence = f"only if {_condition(s)}, {sentence}"
            sentence = sentence[:1].upper() + sentence[1:]
            sentences.append(f"{sentence} (this is {IMPORTANCE[s.weight]}).")
        lines += [f"## {PHASE_TITLES[phase]}", "", " ".join(sentences), ""]
    return "\n".join(lines).rstrip() + "\n"


def render_checklist(playbook: Playbook) -> str:
    lines = [f"# {playbook.name} — checklist", ""]
    current = None
    for s in ordered_steps(playbook):
        if s.phase != current:
            current = s.phase
            lines += ["", f"## {PHASE_TITLES[current]}", ""] if len(lines) > 2 else [f"## {PHASE_TITLES[current]}", ""]
        cond = f" — only if {_condition(s)}" if s.when is not None else ""
        lines.append(f"- [ ] {s.name} ({IMPORTANCE[s.weight]}){cond}")
    return "\n".join(lines).rstrip() + "\n"


def render_structured(playbook: Playbook) -> str:
    lines = [f"# {playbook.name} — structured playbook", "", "Complete steps by ID. Critical steps are checked by a gate before each phase change.", ""]
    for s in ordered_steps(playbook):
        parts = [f"- `{s.id}` [{s.phase.value}, {IMPORTANCE[s.weight]}] {s.name}"]
        if s.after:
            parts.append(f"after: {', '.join('`' + a + '`' for a in s.after)}")
        if s.when is not None:
            parts.append(f"only if {_condition(s)}")
        lines.append("; ".join(parts))
    return "\n".join(lines) + "\n"


RENDERERS = {"narrative": render_narrative, "checklist": render_checklist, "structured": render_structured}


def render(playbook: Playbook, fmt: str) -> str:
    return RENDERERS[fmt](playbook)
