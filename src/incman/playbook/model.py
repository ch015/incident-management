"""YAML playbook format ``incman-playbook/v0`` (DESIGN.md §8.2, v0.1 subset).

    format: incman-playbook/v0
    id: pb-example
    name: Example
    version: "1"
    steps:
      - id: isolate-host
        name: Isolate the affected host
        phase: containment          # one of the six phases
        weight: 9                   # 1 normal, 3 important, 9 critical
        after: [confirm-scope]      # predecessors (DAG; parallel branches are implicit)
        when: {fact: backup_available, equals: true}   # optional branch condition
        description: free text

v0.3 adds optional, display-only keys: top-level ``references`` and
``tags`` (lists of strings) and step-level ``guidance`` (a list of short
instructions). They do not change gates or scoring.

v0.1 implements action steps, predecessor edges (which also express
parallel branches) and a single-equality ``when`` condition as a stand-in for
CACAO ``if-condition``. CACAO 2.0 export is v0.5 work and is not implemented.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from ..case.phases import PHASES, Phase
from ..core.canon import canonical_bytes

FORMAT = "incman-playbook/v0"
WEIGHTS = (1, 3, 9)
CRITICAL = 9
_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_FACT = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_TOP_KEYS = {"format", "id", "name", "version", "description", "steps", "references", "tags"}
_STEP_KEYS = {"id", "name", "phase", "weight", "after", "when", "description", "guidance"}
FactValue = str | int | bool


class PlaybookError(ValueError):
    pass


@dataclass(frozen=True)
class Condition:
    fact: str
    equals: FactValue

    def holds(self, facts: dict[str, Any]) -> bool:
        return self.fact in facts and facts[self.fact] == self.equals and type(facts[self.fact]) is type(self.equals)


@dataclass(frozen=True)
class Step:
    id: str
    name: str
    phase: Phase
    weight: int
    after: tuple[str, ...] = ()
    when: Condition | None = None
    description: str = ""
    guidance: tuple[str, ...] = ()

    @property
    def critical(self) -> bool:
        return self.weight == CRITICAL

    def applicable(self, facts: dict[str, Any]) -> bool:
        return self.when is None or self.when.holds(facts)


@dataclass(frozen=True)
class Playbook:
    id: str
    name: str
    version: str
    steps: tuple[Step, ...]
    sha256: str
    description: str = ""
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    @property
    def facts(self) -> list[str]:
        """Fact names that step conditions read, in first-use order."""
        seen: list[str] = []
        for s in self.steps:
            if s.when is not None and s.when.fact not in seen:
                seen.append(s.when.fact)
        return seen

    def step(self, step_id: str) -> Step:
        for step in self.steps:
            if step.id == step_id:
                return step
        raise PlaybookError(f"unknown step {step_id!r}")

    def has_step(self, step_id: str) -> bool:
        return any(s.id == step_id for s in self.steps)

    def topological_order(self) -> list[Step]:
        """Kahn's algorithm; ties broken by (phase, declaration order) so output is stable."""
        rank = {s.id: (s.phase.index, i) for i, s in enumerate(self.steps)}
        indegree = {s.id: len(s.after) for s in self.steps}
        children: dict[str, list[str]] = {s.id: [] for s in self.steps}
        for s in self.steps:
            for parent in s.after:
                children[parent].append(s.id)
        ready = sorted((sid for sid, d in indegree.items() if d == 0), key=rank.__getitem__)
        order: list[str] = []
        while ready:
            sid = ready.pop(0)
            order.append(sid)
            for child in children[sid]:
                indegree[child] -= 1
                if indegree[child] == 0:
                    ready.append(child)
            ready.sort(key=rank.__getitem__)
        if len(order) != len(self.steps):
            raise PlaybookError("playbook steps contain a cycle")
        return [self.step(sid) for sid in order]


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise PlaybookError(msg)


def _str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(v, str) for v in value)


def _parse_condition(raw: Any, where: str) -> Condition:
    _require(isinstance(raw, dict) and set(raw) == {"fact", "equals"}, f"{where}: when needs exactly 'fact' and 'equals'")
    fact, equals = raw["fact"], raw["equals"]
    _require(isinstance(fact, str) and bool(_FACT.match(fact)), f"{where}: invalid fact name")
    _require(isinstance(equals, (str, int, bool)) and not isinstance(equals, float), f"{where}: equals must be str, int or bool")
    return Condition(fact, equals)


def parse_playbook(data: Any, source: bytes | None = None) -> Playbook:
    """Validate ``data``. ``sha256`` is over ``source`` (the file bytes) when given,
    else over the JCS form of the validated data, so in-memory playbooks differ (IMPL-REVIEW I-m7).
    """
    _require(isinstance(data, dict), "playbook must be a mapping")
    unknown = set(data) - _TOP_KEYS
    _require(not unknown, f"unknown top-level keys: {sorted(unknown)}")
    _require(data.get("format") == FORMAT, f"format must be {FORMAT!r}")
    pid = data.get("id")
    _require(isinstance(pid, str) and bool(_ID.match(pid)), "id must match [a-z0-9][a-z0-9-]*")
    name = data.get("name")
    _require(isinstance(name, str) and bool(name.strip()), "name is required")
    version = data.get("version", "1")
    _require(isinstance(version, str), "version must be a string (quote it in YAML)")
    raw_steps = data.get("steps")
    _require(isinstance(raw_steps, list) and len(raw_steps) > 0, "steps must be a non-empty list")

    steps: list[Step] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_steps):
        where = f"steps[{index}]"
        _require(isinstance(raw, dict), f"{where}: must be a mapping")
        unknown = set(raw) - _STEP_KEYS
        _require(not unknown, f"{where}: unknown keys {sorted(unknown)}")
        sid = raw.get("id")
        _require(isinstance(sid, str) and bool(_ID.match(sid)), f"{where}: invalid id")
        _require(sid not in seen, f"{where}: duplicate id {sid!r}")
        seen.add(sid)
        sname = raw.get("name")
        _require(isinstance(sname, str) and bool(sname.strip()), f"{where}: name is required")
        try:
            phase = Phase(raw.get("phase"))
        except ValueError:
            raise PlaybookError(f"{where}: phase must be one of {[p.value for p in PHASES]}") from None
        weight = raw.get("weight")
        _require(type(weight) is int and weight in WEIGHTS, f"{where}: weight must be 1, 3 or 9")
        after = raw.get("after", [])
        _require(isinstance(after, list) and all(isinstance(a, str) for a in after), f"{where}: after must be a list of ids")
        _require(len(set(after)) == len(after), f"{where}: duplicate predecessor")
        _require(sid not in after, f"{where}: a step cannot follow itself")
        when = _parse_condition(raw["when"], where) if "when" in raw else None
        desc = raw.get("description", "")
        _require(isinstance(desc, str), f"{where}: description must be a string")
        guidance = raw.get("guidance", [])
        _require(_str_list(guidance), f"{where}: guidance must be a list of strings")
        steps.append(Step(sid, sname, phase, weight, tuple(after), when, desc, tuple(guidance)))

    by_id = {s.id: s for s in steps}
    for s in steps:
        for parent in s.after:
            _require(parent in by_id, f"step {s.id!r}: unknown predecessor {parent!r}")
            _require(
                by_id[parent].phase.index <= s.phase.index,
                f"step {s.id!r}: predecessor {parent!r} is in a later phase ({by_id[parent].phase.value})",
            )
    desc = data.get("description", "")
    _require(isinstance(desc, str), "description must be a string")
    refs, tags = data.get("references", []), data.get("tags", [])
    _require(_str_list(refs), "references must be a list of strings")
    _require(_str_list(tags), "tags must be a list of strings")
    digest = hashlib.sha256(source if source is not None else canonical_bytes(data)).hexdigest()
    playbook = Playbook(pid, name, version, tuple(steps), digest, desc, tuple(refs), tuple(tags))
    playbook.topological_order()  # raises on cycles
    return playbook


def load_playbook(path: str | Path) -> Playbook:
    return parse_playbook_bytes(Path(path).read_bytes(), str(path))


def parse_playbook_bytes(source: bytes, name: str = "playbook") -> Playbook:
    path = name
    try:
        data = yaml.safe_load(source)
    except yaml.YAMLError as exc:
        raise PlaybookError(f"{path}: invalid YAML: {exc}") from exc
    return parse_playbook(data, source)
