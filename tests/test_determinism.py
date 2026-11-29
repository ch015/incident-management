"""Byte-level determinism of the sample run (DESIGN.md §9.2)."""

import pytest

from incman.demo import run_demo

KEY = bytes(range(32))


@pytest.mark.parametrize("gate", ["none", "soft", "hard"])
@pytest.mark.parametrize("seed", [1, 7])
def test_demo_outputs_are_byte_identical(tmp_path, seed, gate):
    a = run_demo(tmp_path / "a", seed=seed, gate=gate, key=KEY)
    b = run_demo(tmp_path / "b", seed=seed, gate=gate, key=KEY)
    assert a.report.ok and b.report.ok
    for name in ("events.jsonl", "timeline.json", "timeline.md", "timeline-summary.md", "anchors.jsonl", "summary.json"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes(), name


def test_seed_changes_the_run(tmp_path):
    a = run_demo(tmp_path / "a", seed=1, key=KEY)
    b = run_demo(tmp_path / "b", seed=2, key=KEY)
    assert (tmp_path / "a" / "events.jsonl").read_bytes() != (tmp_path / "b" / "events.jsonl").read_bytes()
    assert a.summary["head_hash"] != b.summary["head_hash"]


def test_gate_modes_differ_as_designed(tmp_path):
    none = run_demo(tmp_path / "n", gate="none", key=KEY).summary
    soft = run_demo(tmp_path / "s", gate="soft", key=KEY).summary
    hard = run_demo(tmp_path / "h", gate="hard", key=KEY).summary
    assert none["open_applicable_steps"] == ["revoke-sessions"]
    assert soft["gate_warnings"] == 1 and soft["open_applicable_steps"] == []
    assert hard["gate_blocks"] == 1 and hard["open_applicable_steps"] == []
