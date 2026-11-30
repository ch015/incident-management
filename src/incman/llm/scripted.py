"""Scripted stand-in for a model, used only to record offline fixtures.

This is **not** an LLM and its outputs are not model results. It answers in
the Messages API response shape so the T3a loop, the fixture replay, the cache
and the budget can be tested end to end without a network.

Policy: read the rendered playbook from the first user message, then walk the
phases in order. In each phase it performs that phase's steps in listed order,
except that it slips on the second critical step it meets (to exercise gates).
On a gate warning it completes the listed steps, then moves on. It skips
conditional steps (it sets no facts). In manual-timeline conditions it writes a
timeline entry after each step, stamped with the current minute. Token counts
in ``usage`` are rough estimates (bytes / 3), not provider counts.
"""

from __future__ import annotations

import json
import re
from typing import Any

from .provider import rough_tokens

PHASES = ["detection", "triage", "containment", "eradication", "recovery", "post_incident"]
_TITLES = {"Detection": "detection", "Triage": "triage", "Containment": "containment", "Eradication": "eradication", "Recovery": "recovery", "Post-incident review": "post_incident"}
_STRUCT = re.compile(r"^- `([a-z0-9-]+)` \[([a-z_]+), (critical|important|routine)\] (.*)$")
_CHECK = re.compile(r"^- \[ \] (.*) \((critical|important|routine)\)( — only if .*)?$")
_NOW = re.compile(r"minute (\d+)")


def parse_playbook(text: str) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    phase = None
    for line in text.splitlines():
        m = _STRUCT.match(line)
        if m:
            sid, ph, imp, rest = m.groups()
            steps.append({"id": sid, "name": rest.split(";")[0], "phase": ph, "critical": imp == "critical", "conditional": "only if" in rest})
            continue
        if line.startswith("## "):
            phase = _TITLES.get(line[3:].strip())
            continue
        m = _CHECK.match(line)
        if m and phase:
            steps.append({"id": None, "name": m.group(1), "phase": phase, "critical": m.group(2) == "critical", "conditional": bool(m.group(3))})
            continue
        if phase and line and not line.startswith("#") and "(this is" in line:
            for sentence in re.findall(r"([^.]*?\(this is (critical|important|routine)\)\.)", line):
                s, imp = sentence
                conditional = s.strip().lower().startswith("only if")
                body = re.sub(r"\s*\(this is \w+\)\.$", "", s.strip())
                body = re.sub(r"^only if [^,]*, ", "", body, flags=re.I)
                body = re.sub(r"^after you .*?, (?=[a-z])", "", body, flags=re.I)
                steps.append({"id": None, "name": body[:1].upper() + body[1:], "phase": phase, "critical": imp == "critical", "conditional": conditional})
    return steps


class ScriptedPolicy:
    name = "scripted-stand-in"

    def __init__(self) -> None:
        self.queue: list[tuple[str, dict[str, Any]]] = []
        self.started = False
        self.n = 0

    def _plan(self, first: str) -> None:
        steps = parse_playbook(first)
        manual = "you keep it by hand" in first
        ids = any(s["id"] for s in steps)
        slips = 0
        for i, phase in enumerate(PHASES):
            for s in [s for s in steps if s["phase"] == phase and not s["conditional"]]:
                if s["critical"] and ids:
                    slips += 1
                    if slips == 2:
                        continue  # the deliberate slip
                if ids:
                    self.queue.append(("complete_step", {"step_id": s["id"]}))
                else:
                    self.queue.append(("record_action", {"text": s["name"]}))
                if manual:
                    self.queue.append(("add_timeline_entry", {"text": f"{s['name']} — done", "minute": -1}))
            if i + 1 < len(PHASES):
                self.queue.append(("move_to_phase", {"phase": PHASES[i + 1]}))
        self.queue.append(("close_case", {"summary": "exercise finished"}))

    def complete(self, request: dict[str, Any]) -> dict[str, Any]:
        messages = request["messages"]
        if not self.started:
            self._plan(messages[0]["content"])
            self.started = True
        last = messages[-1]["content"]
        last_text = last if isinstance(last, str) else " ".join(b.get("content", "") for b in last if isinstance(b, dict))
        now = int(_NOW.findall(last_text)[-1]) if _NOW.findall(last_text) else 0
        gate = re.search(r"gate: open critical steps: ([a-z0-9, -]+)\.", last_text)
        if gate and self._last is not None:
            fixes = [("complete_step", {"step_id": sid.strip()}) for sid in gate.group(1).split(",") if sid.strip()]
            self.queue = fixes + [self._last] + self.queue  # complete the listed steps, then retry
        name, args = self.queue.pop(0) if self.queue else ("close_case", {"summary": "exercise finished", "confirm": True})
        if name == "add_timeline_entry":
            args = {**args, "minute": now}
        if name in ("move_to_phase", "close_case"):
            self._last = (name, args)
        self.n += 1
        content = [{"type": "text", "text": f"Next: {name}."}, {"type": "tool_use", "id": f"toolu_{self.n:04d}", "name": name, "input": args}]
        return {
            "content": content,
            "stop_reason": "tool_use",
            "usage": {"input_tokens": rough_tokens(request), "output_tokens": len(json.dumps(content)) // 3 + 1},
            "model": self.name,
        }

    _last: tuple[str, dict[str, Any]] | None = None
