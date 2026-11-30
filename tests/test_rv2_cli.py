"""Review v0.2: V-m14 (anchor summary wording)."""

from __future__ import annotations

from incman.cli import main


def test_anchor_summary_does_not_call_mismatched_records_uncovered(tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out)]) == 0
    t = tmp_path / "t.sqlite"
    assert main(["tamper", str(out / "case.sqlite"), "--out", str(t), "--case", "case-demo-7", "--seq", "20", "--mode", "edit", "--recompute"]) == 0
    capsys.readouterr()
    assert main(["verify", str(t), "--case", "case-demo-7", "--anchors", str(out / "anchors.jsonl")]) == 1
    text = capsys.readouterr().out
    assert "not covered by H" not in text
    assert "after the last matching anchor" in text
