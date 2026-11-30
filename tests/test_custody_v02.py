"""v0.2 custody: evidence store, new tamper modes, anchor time bounds, full matrix (DESIGN.md §5.5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from incman.case.engine import CaseEngine, CaseError
from incman.case.state import replay
from incman.cli import main
from incman.core.anchor import HeadAnchorSink, read_anchors
from incman.core.clock import MINUTE, VirtualClock
from incman.core.store import EventStore
from incman.core.tamper import TamperError, tamper_copy
from incman.core.verify import verify_records
from incman.evidence.store import EvidenceStore, synthetic_evidence
from incman.sim.custody import run_matrix

from .conftest import T0

ROOT = Path(__file__).resolve().parents[1]


def _case(tmp_path: Path, n: int = 20, with_evidence_at: int = 3):
    clock = VirtualClock(T0)
    anchors = tmp_path / "anchors.jsonl"
    ev = EvidenceStore(tmp_path / "evidence")
    db = tmp_path / "c.sqlite"
    with EventStore(db, observers=[HeadAnchorSink(anchors, interval=4, clock=clock.now)]) as store:
        eng = CaseEngine.open(store, clock, "c1", title="t", actor="a1", gate="none")
        for i in range(1, n):
            clock.advance(MINUTE)
            if i == with_evidence_at:
                item = ev.put(synthetic_evidence(1, "ev-1", 256))
                eng.register_evidence("ev-1", sha256=item.sha256, size=item.size, actor="a1")
            else:
                eng.add_note(f"n{i}", actor="a1")
    return db, anchors, ev


def _verify(db, anchors=None, ev=None):
    with EventStore(db, readonly=True) as s:
        return verify_records("c1", s.raw_records("c1"), anchors=read_anchors(anchors, "c1") if anchors else None, evidence=ev)


def test_evidence_bytes_changed_after_registration_is_detected(tmp_path):
    db, _, ev = _case(tmp_path)
    assert _verify(db, ev=ev).ok
    digest = json.loads(next(r.body for r in EventStore(db, readonly=True).raw_records("c1") if r.seq == 3))["payload"]["sha256"]
    path = ev.path(digest)
    data = bytearray(path.read_bytes())
    data[-1] ^= 1
    path.write_bytes(bytes(data))
    report = _verify(db, ev=ev)
    assert [f.code for f in report.findings] == ["evidence_mismatch"]
    assert report.first_bad_seq == 3


def test_missing_evidence_file_is_reported(tmp_path):
    db, _, ev = _case(tmp_path)
    for p in ev.root.iterdir():
        p.unlink()
    assert [f.code for f in _verify(db, ev=ev).findings] == ["evidence_missing"]


def test_anchor_time_bound_catches_forward_shift_before_last_anchor(tmp_path):
    db, anchors, _ = _case(tmp_path)
    out, aout = tmp_path / "t.sqlite", tmp_path / "t.jsonl"
    tamper_copy(db, out, case_id="c1", seq=5, mode="timeshift", recompute=True, anchors_in=anchors, anchors_out=aout, shift_ms=60 * MINUTE)
    report = _verify(out, anchors=aout)
    assert {f.code for f in report.findings} == {"anchor_time_bound"}


def test_forward_shift_after_last_anchor_is_not_detected(tmp_path):
    db, anchors, _ = _case(tmp_path, n=22)  # anchors at 3, 7, 11, 15, 19; 20, 21 after
    out, aout = tmp_path / "t.sqlite", tmp_path / "t.jsonl"
    tamper_copy(db, out, case_id="c1", seq=20, mode="timeshift", recompute=True, anchors_in=anchors, anchors_out=aout, shift_ms=60 * MINUTE)
    assert _verify(out, anchors=aout).ok


def test_anchor_lines_without_anchored_at_still_parse(tmp_path):
    p = tmp_path / "a.jsonl"
    p.write_text('{"case_id":"c1","count":1,"hash":"' + "0" * 64 + '","record_time":1,"seq":0}\n', encoding="utf-8")
    (a,) = read_anchors(p)
    assert a.anchored_at is None


def test_a2_rewrites_anchors_and_hides_a_recomputed_edit(tmp_path):
    db, anchors, _ = _case(tmp_path)
    a1, a2, aout = tmp_path / "a1.sqlite", tmp_path / "a2.sqlite", tmp_path / "a2.jsonl"
    tamper_copy(db, a1, case_id="c1", seq=5, mode="edit", recompute=True)
    assert not _verify(a1, anchors=anchors).ok
    tamper_copy(db, a2, case_id="c1", seq=5, mode="edit", recompute=True, anchors_in=anchors, anchors_out=aout, rewrite_anchors=True)
    assert _verify(a2, anchors=aout).ok


@pytest.mark.parametrize("mode", ["reorder", "insert"])
def test_reorder_and_insert_without_recompute_are_detected(tmp_path, mode):
    db, _, _ = _case(tmp_path)
    out = tmp_path / "t.sqlite"
    tamper_copy(db, out, case_id="c1", seq=8, mode=mode, recompute=False)
    assert not _verify(out).ok


@pytest.mark.parametrize("mode", ["reorder", "insert"])
def test_reorder_and_insert_with_recompute_pass_without_anchors(tmp_path, mode):
    db, _, _ = _case(tmp_path)
    out = tmp_path / "t.sqlite"
    tamper_copy(db, out, case_id="c1", seq=8, mode=mode, recompute=True)
    assert _verify(out).ok


def test_a2_without_recompute_is_refused(tmp_path):
    db, anchors, _ = _case(tmp_path)
    with pytest.raises(TamperError):
        tamper_copy(db, tmp_path / "x.sqlite", case_id="c1", seq=5, mode="edit", recompute=False,
                    anchors_in=anchors, anchors_out=tmp_path / "x.jsonl", rewrite_anchors=True)


def test_custody_events_and_replay_rules(store):
    eng = CaseEngine.open(store, VirtualClock(T0), "c2", title="t", actor="a1", gate="none")
    eng.register_evidence("ev", sha256="a" * 64, size=1, actor="a1")
    with pytest.raises(CaseError):
        eng.register_evidence("ev", sha256="a" * 64, size=1, actor="a1")
    with pytest.raises(CaseError):
        eng.transfer_evidence("ev", to="A1 ", actor="a1", reason="same person")
    eng.transfer_evidence("ev", to="lab-1", actor="a1", reason="to lab")
    assert eng.state.evidence["ev"]["custodian"] == "lab-1"
    # A transfer written past the engine with a wrong "from" is flagged on replay.
    store.append("c2", "evidence_transferred", "a1", {"evidence_id": "ev", "from": "a1", "to": "x", "reason": "r"}, record_time=T0)
    store.append("c2", "evidence_registered", "a1", {"evidence_id": "ev", "sha256": "b" * 64, "size": 1, "custodian": "a1"}, record_time=T0)
    codes = [c for _, c in replay("c2", store.events("c2")).violations]
    assert codes == ["custody_mismatch", "evidence_duplicate"]


def test_full_matrix_agrees_and_has_no_false_alarms(tmp_path):
    result = run_matrix(ROOT / "specs" / "custody" / "matrix.yaml", tmp_path)
    assert result["false_alarm_rate"] == 0
    assert result["disagreements"] == []
    assert result["matrix_agreement"] == 1.0
    assert result["cells_run"] == 117  # 110 + 7 K8 backward-shift cases (review V-m8)
    assert (tmp_path / "custody-matrix.md").read_text(encoding="utf-8").count("|") > 50


def test_matrix_output_is_deterministic(tmp_path):
    run_matrix(ROOT / "specs" / "custody" / "matrix.yaml", tmp_path / "a")
    run_matrix(ROOT / "specs" / "custody" / "matrix.yaml", tmp_path / "b")
    for name in ("custody-matrix.json", "custody-matrix.md"):
        assert (tmp_path / "a" / name).read_bytes() == (tmp_path / "b" / name).read_bytes()


def test_cli_tamper_reorder_then_verify_fails(tmp_path, capsys):
    db, _, _ = _case(tmp_path)
    out = tmp_path / "t.sqlite"
    assert main(["tamper", str(db), "--out", str(out), "--case", "c1", "--seq", "8", "--mode", "reorder"]) == 0
    assert main(["verify", str(out), "--case", "c1"]) == 1
    assert main(["verify", str(db), "--case", "c1", "--evidence-dir", str(tmp_path / "evidence")]) == 0
