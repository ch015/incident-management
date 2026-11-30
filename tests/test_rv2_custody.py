"""Review v0.2: V-m8 (K8 backward shift case)."""

from __future__ import annotations

from pathlib import Path

from incman.sim.custody import run_matrix

ROOT = Path(__file__).resolve().parents[1]


def test_k8_backward_shift_is_run_in_every_column(tmp_path):
    res = run_matrix(ROOT / "specs" / "custody" / "matrix.yaml", tmp_path)
    back = [c for c in res["cells"] if c["k"] == "K8" and c["case"] == "back"]
    assert len(back) == 7
    assert res["matrix_agreement"] == 1.0
    by_col = {c["column"]: c["detected"] for c in back}
    assert by_col["A0-H"] and by_col["A1-H"] and not by_col["A2-H"] and not by_col["A1-M"]
