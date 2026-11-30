"""Tabletop session for a human participant (T3b, DESIGN.md §7.4): data collection only.

The participant types commands; each becomes the same tool call the T3a loop
uses, so people, the LLM loop and the scorer share one interface and one
scoring path. The session writes the case log (``events.jsonl``), the
pre-registered scores (``score.json``) and session metadata (``session.json``)
holding a pseudonymous participant code, never a name.

Time: every command takes simulated time as in T3a (step durations are the T2
draws for that step). The fixed real-time speed-up of §7.4 is not implemented
yet; facilitators should keep the 45-minute limit by wall clock.

Commands::

    help | steps | done <step-id> | did <free text> | fact <name>=<true|false|text>
    move <phase> [confirm] | skip <step-id> <reason> | timeline <minute> <text>
    wait <minutes> | close [confirm] <summary> | quit
"""

from __future__ import annotations

import json
import re
import shlex
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, TextIO

from ..core.store import export_jsonl
from ..playbook.render import render
from ..scoring.run_score import score_run
from ..sim.scenario import generate_variant, load_all
from ..sim.t2 import CONDITIONS
from ..llm.responder import run_llm

_PSEUDONYM = re.compile(r"^P\d{2,3}$")


class SessionError(ValueError):
    pass


class HumanProvider:
    """Turns typed lines into tool calls. ``read`` and ``write`` default to stdin/stdout."""

    name = "human"

    def __init__(self, read: Callable[[], str], write: Callable[[str], None], fmt: str, playbook_text: str) -> None:
        self.read, self.write, self.fmt, self.playbook_text = read, write, fmt, playbook_text
        self.n = 0

    def _show(self, request: dict[str, Any]) -> None:
        last = request["messages"][-1]["content"]
        if isinstance(last, str):
            self.write(last + "\n")
        else:
            for block in last:
                self.write(str(block.get("content", "")) + "\n")

    def complete(self, request: dict[str, Any]) -> dict[str, Any]:
        self._show(request)
        while True:
            self.write("> ")
            line = self.read()
            if line == "":
                line = "quit"
            try:
                name, args = parse_command(line.strip())
            except SessionError as exc:
                self.write(f"{exc}\n")
                continue
            if name == "help":
                self.write(__doc__.split("Commands::", 1)[1] + "\n")
                continue
            if name == "steps":
                self.write(self.playbook_text + "\n")
                continue
            if name == "quit":
                return {"content": [{"type": "text", "text": "participant ended the session"}], "stop_reason": "end_turn", "usage": {}}
            self.n += 1
            return {"content": [{"type": "tool_use", "id": f"human_{self.n:04d}", "name": name, "input": args}], "stop_reason": "tool_use", "usage": {}}


def parse_command(line: str) -> tuple[str, dict[str, Any]]:
    if not line:
        raise SessionError("type a command (help lists them)")
    try:
        parts = shlex.split(line)
    except ValueError as exc:
        raise SessionError(f"cannot parse: {exc}") from None
    cmd, rest = parts[0].lower(), parts[1:]
    if cmd in ("help", "steps", "quit"):
        return cmd, {}
    if cmd == "done" and len(rest) == 1:
        return "complete_step", {"step_id": rest[0]}
    if cmd == "did" and rest:
        return "record_action", {"text": " ".join(rest)}
    if cmd == "fact" and len(rest) == 1 and "=" in rest[0]:
        name, value = rest[0].split("=", 1)
        val: bool | str = {"true": True, "false": False}.get(value.lower(), value)
        return "set_fact", {"name": name, "value": val}
    if cmd == "move" and rest:
        return "move_to_phase", {"phase": rest[0], "confirm": "confirm" in rest[1:]}
    if cmd == "skip" and len(rest) >= 2:
        return "skip_step", {"step_id": rest[0], "reason": " ".join(rest[1:])}
    if cmd == "timeline" and len(rest) >= 2 and rest[0].lstrip("-").isdigit():
        return "add_timeline_entry", {"minute": int(rest[0]), "text": " ".join(rest[1:])}
    if cmd == "wait" and len(rest) == 1 and rest[0].isdigit():
        return "wait", {"minutes": int(rest[0])}
    if cmd == "close":
        confirm = bool(rest) and rest[0] == "confirm"
        return "close_case", {"summary": " ".join(rest[1:] if confirm else rest) or "closed", "confirm": confirm}
    raise SessionError(f"unknown or incomplete command: {line!r} (help lists them)")


def run_session(
    root: Path,
    *,
    family: str,
    variant_index: int,
    condition: str,
    participant: str,
    consent_recorded: bool,
    out: Path,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> dict[str, Any]:
    if not consent_recorded:
        raise SessionError("record consent first (docs/human-study/consent-form.md), then pass --consent-recorded")
    if not _PSEUDONYM.match(participant):
        raise SessionError("participant must be a pseudonymous code such as P01, never a name")
    if condition not in CONDITIONS:
        raise SessionError(f"unknown condition {condition}")
    templates = {t.family: t for t in load_all(root)}
    if family not in templates:
        raise SessionError(f"unknown family {family}")
    t = templates[family]
    variant = json.loads(generate_variant(t, variant_index).to_json())
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    fmt = CONDITIONS[condition]["format"]
    provider = HumanProvider(stdin.readline, stdout.write, fmt, render(t.playbook, fmt))
    run = run_llm(variant, condition, 0, t.playbook, t.matchers, provider, model="human", max_turns=1000, root=root)
    score = score_run(variant, condition, CONDITIONS[condition]["timeline"] == "manual", run.events, run.trace, t.matchers, t.signal_matchers)
    out.mkdir(parents=True, exist_ok=True)
    (out / "events.jsonl").write_bytes(export_jsonl(run.events))
    (out / "score.json").write_text(json.dumps(score, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    session = {
        "participant": participant,
        "consent_recorded": True,
        "family": family,
        "variant": variant["id"],
        "condition": condition,
        "turns": run.turns,
        "ended_by": run.ended_by,
        "study_status": "collection tool only; T3b has not been run (DESIGN.md §7.4)",
    }
    (out / "session.json").write_text(json.dumps(session, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"session": session, "score": score}
