"""Review v0.2: V-m1 (time cap for every kind, partial results), V-m2 (--sample per kind), V-m3 (file names, exit codes)."""

from __future__ import annotations

import json
from pathlib import Path

from incman.cli import main

ROOT = Path(__file__).resolve().parents[1]
EXP = ROOT / "experiments"


def _run(tmp_path, cfg, *extra):
    return main(["experiment", "run", str(cfg), "--out", str(tmp_path / "o"), "--root", str(ROOT), *extra])


def test_rq4_respects_the_time_cap_and_writes_partial_results(tmp_path, capsys):
    rc = _run(tmp_path, EXP / "rq4-exceptions.yaml", "--sample", "2", "--max-minutes", "0.00001")
    assert rc == 1
    summary = json.loads((tmp_path / "o" / "summary.json").read_text(encoding="utf-8"))
    assert summary["stopped"] and len(summary["grid"]) < 12


def test_rq3_respects_the_time_cap(tmp_path):
    assert _run(tmp_path, EXP / "rq3-custody.yaml", "--max-minutes", "0") == 1
    summary = json.loads((tmp_path / "o" / "custody-matrix.json").read_text(encoding="utf-8"))
    assert summary["stopped"]


def test_t2_overtime_keeps_the_runs_done_so_far(tmp_path):
    assert _run(tmp_path, EXP / "t2-main.yaml", "--max-minutes", "0") == 1
    summary = json.loads((tmp_path / "o" / "summary.json").read_text(encoding="utf-8"))
    assert summary["stopped"] and summary["runs"] >= 1


def test_rq4_sample_prints_an_estimate(tmp_path, capsys):
    assert _run(tmp_path, EXP / "rq4-exceptions.yaml", "--sample", "2") == 0
    assert "estimated full run" in capsys.readouterr().out


def test_rq3_sample_runs_fewer_cells_and_estimates(tmp_path, capsys):
    assert _run(tmp_path, EXP / "rq3-custody.yaml", "--sample", "5") == 0
    out = capsys.readouterr().out
    assert "estimated full run" in out
    assert json.loads((tmp_path / "o" / "custody-matrix.json").read_text(encoding="utf-8"))["cells_run"] <= 5


def test_rq3_prints_the_files_it_wrote_and_fails_on_disagreement(tmp_path, capsys):
    assert _run(tmp_path, EXP / "rq3-custody.yaml") == 0
    out = capsys.readouterr().out
    assert "custody-matrix.json" in out and "summary.json" not in out
    bad = (ROOT / "specs" / "custody" / "matrix.yaml").read_text(encoding="utf-8").replace("K6: [miss,", "K6: [detect,")
    (tmp_path / "m.yaml").write_text(bad, encoding="utf-8")
    cfg = tmp_path / "c.yaml"
    cfg.write_text(f"format: incman-experiment/v0\nkind: custody\nname: x\nmatrix: {tmp_path / 'm.yaml'}\n", encoding="utf-8")
    assert _run(tmp_path, cfg) == 1


def test_t3a_budget_stop_is_not_success(tmp_path):
    text = (EXP / "t3a-pilot.yaml").read_text(encoding="utf-8").replace("max_calls: 400", "max_calls: 5")
    cfg = tmp_path / "t.yaml"
    cfg.write_text(text, encoding="utf-8")
    assert _run(tmp_path, cfg) == 1
