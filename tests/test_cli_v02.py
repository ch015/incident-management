"""v0.2 CLI commands: scenario, render, experiment, custody-matrix."""

from __future__ import annotations

from pathlib import Path

from incman.cli import main

ROOT = Path(__file__).resolve().parents[1]


def test_scenario_generate_matches_committed_splits(tmp_path, capsys):
    assert main(["scenario", "generate", "--out", str(tmp_path), "--root", str(ROOT)]) == 0
    out = capsys.readouterr().out
    assert "matches specs/splits/dev.txt: yes" in out and "matches specs/splits/test.txt: yes" in out
    assert len(list(tmp_path.rglob("v*.json"))) == 80


def test_render_formats(capsys):
    pb = str(ROOT / "specs" / "playbooks" / "s08-lost-laptop" / "playbook.yaml")
    assert main(["render", pb, "--format", "checklist"]) == 0
    assert "- [ ] Check disk encryption status in device management (critical)" in capsys.readouterr().out
    assert main(["render", pb, "--format", "structured"]) == 0
    assert "`check-encryption` [triage, critical]" in capsys.readouterr().out


def test_experiment_sample_prints_an_estimate(tmp_path, capsys):
    assert main(["experiment", "run", str(ROOT / "experiments" / "t2-main.yaml"), "--out", str(tmp_path), "--root", str(ROOT), "--sample", "12"]) == 0
    out = capsys.readouterr().out
    assert "runs: 12 of 900 planned" in out and "estimated full run" in out
    assert (tmp_path / "manifest.json").exists()


def test_experiment_overtime_stops_with_partial_results(tmp_path, capsys):
    """Changed in the v0.2 review (V-m1): partial results and exit 1 instead of an error."""
    rc = main(["experiment", "run", str(ROOT / "experiments" / "t2-main.yaml"), "--out", str(tmp_path), "--root", str(ROOT), "--max-minutes", "0"])
    assert rc == 1 and "stopped: time cap" in capsys.readouterr().out
    assert "Incomplete" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_custody_matrix_command(tmp_path, capsys):
    assert main(["custody-matrix", "--matrix", str(ROOT / "specs" / "custody" / "matrix.yaml"), "--out", str(tmp_path)]) == 0
    assert "agreement 1.0" in capsys.readouterr().out
