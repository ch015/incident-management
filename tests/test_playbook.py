import copy

import pytest
import yaml

from incman.case.phases import Phase
from incman.demo import sample_playbook_path
from incman.playbook.model import PlaybookError, load_playbook, parse_playbook

from .conftest import FIXTURES

BASE = yaml.safe_load((FIXTURES / "playbooks" / "small.yaml").read_text())


def variant(mutate):
    data = copy.deepcopy(BASE)
    mutate(data)
    return data


def test_sample_and_fixture_load():
    pb = load_playbook(sample_playbook_path())
    assert pb.id == "pb-phishing-mailbox" and len(pb.steps) == 12
    assert {s.phase for s in pb.steps} == set(Phase)
    small = load_playbook(FIXTURES / "playbooks" / "small.yaml")
    assert len(small.sha256) == 64


def test_topological_order_respects_edges_and_is_stable(small_playbook):
    order = [s.id for s in small_playbook.topological_order()]
    pos = {sid: i for i, sid in enumerate(order)}
    for s in small_playbook.steps:
        for parent in s.after:
            assert pos[parent] < pos[s.id]
    assert order == [s.id for s in small_playbook.topological_order()]
    assert order[0] == "triage-a"


def test_gate_steps_follow_conditions(small_playbook):
    ids = lambda facts: [s.id for s in small_playbook.gate_steps(Phase.CONTAINMENT, facts)]  # noqa: E731
    assert ids({}) == ["triage-a", "contain-a"]
    assert ids({"backup": True}) == ["triage-a", "contain-a", "contain-c"]
    assert ids({"backup": 1}) == ["triage-a", "contain-a"]  # type must match


BAD = {
    "wrong format": lambda d: d.update(format="incman-playbook/v9"),
    "unknown top key": lambda d: d.update(extra=1),
    "bad id": lambda d: d.update(id="Bad ID"),
    "unquoted version": lambda d: d.update(version=1),
    "no steps": lambda d: d.update(steps=[]),
    "duplicate step": lambda d: d["steps"].append(dict(d["steps"][0])),
    "bad phase": lambda d: d["steps"][0].update(phase="cleanup"),
    "weight 5": lambda d: d["steps"][0].update(weight=5),
    "float weight": lambda d: d["steps"][0].update(weight=9.0),
    "bool weight": lambda d: d["steps"][0].update(weight=True),
    "unknown step key": lambda d: d["steps"][0].update(command="bash"),
    "unknown predecessor": lambda d: d["steps"][1].update(after=["nope"]),
    "self loop": lambda d: d["steps"][1].update(after=["contain-a"]),
    "later-phase predecessor": lambda d: d["steps"][0].update(after=["contain-a"]),
    "cycle": lambda d: (d["steps"][1].update(after=["contain-b"]), d["steps"][2].update(after=["contain-a"])),
    "bad condition": lambda d: d["steps"][3].update(when={"fact": "backup"}),
    "float condition": lambda d: d["steps"][3].update(when={"fact": "backup", "equals": 1.5}),
}


@pytest.mark.parametrize("name", sorted(BAD))
def test_invalid_playbooks_are_rejected(name):
    with pytest.raises(PlaybookError):
        parse_playbook(variant(BAD[name]))


def test_invalid_yaml(tmp_path):
    path = tmp_path / "x.yaml"
    path.write_text("format: [unclosed")
    with pytest.raises(PlaybookError, match="invalid YAML"):
        load_playbook(path)
