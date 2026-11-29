"""Regression tests for IMPL-REVIEW I-M2 and I-m2."""

import pytest

from incman.cli import main
from incman.core.anchor import HeadAnchorSink, HmacSigner, read_anchors
from incman.core.store import EventStore
from incman.core.tamper import tamper_copy
from incman.core.verify import verify_records

from .conftest import T0

CASE = "case-a"
KEY = bytes(range(32))


@pytest.fixture
def written(tmp_path):
    """27 records, anchors at seq 7, 15, 23 and a checkpoint at 26 (like the demo)."""
    db, anchors = tmp_path / "src.sqlite", tmp_path / "anchors.jsonl"
    sink = HeadAnchorSink(anchors, interval=8)
    with EventStore(db, mac=HmacSigner(KEY), observers=[sink]) as s:
        events = [s.append(CASE, "case_opened", "a1", {"title": "t", "gate": "none"}, record_time=T0)]
        events += [s.append(CASE, "note_added", "a1", {"text": f"n{i}"}, record_time=T0 + i) for i in range(1, 27)]
    sink.checkpoint(events[-1])
    return db, anchors


def records(db):
    with EventStore(db, readonly=True) as s:
        return s.raw_records(CASE)


def test_anchor_file_without_this_case_fails(written, tmp_path):
    db, _ = written
    foreign = tmp_path / "foreign.jsonl"
    with EventStore(tmp_path / "o.sqlite", observers=[HeadAnchorSink(foreign, interval=2)]) as s:
        for i in range(4):
            s.append("other-case", "x", "a1", {}, record_time=T0 + i)
    report = verify_records(CASE, records(db), anchors=read_anchors(foreign, CASE))
    assert not report.ok and [f.code for f in report.findings] == ["anchor_none"]
    assert report.anchors_matched == 0


def test_no_anchor_argument_is_not_anchor_none(written):
    db, _ = written
    assert verify_records(CASE, records(db)).ok


def test_cli_reports_anchor_coverage(written, tmp_path, capsys):
    db, anchors = written
    assert main(["verify", str(db), "--case", CASE, "--anchors", str(anchors)]) == 0
    out = capsys.readouterr().out
    assert "4 anchors given, 4 matched" in out and "0 records after the last matching anchor" in out
    empty = tmp_path / "empty.jsonl"
    empty.write_text("")
    assert main(["verify", str(db), "--case", CASE, "--anchors", str(empty)]) == 1
    assert "anchor_none" in capsys.readouterr().out


def test_records_after_last_anchor_are_counted(tmp_path):
    db, anchors = tmp_path / "d.sqlite", tmp_path / "a.jsonl"
    with EventStore(db, observers=[HeadAnchorSink(anchors, interval=8)]) as s:
        for i in range(12):
            s.append(CASE, "x", "a1", {}, record_time=T0 + i)
    report = verify_records(CASE, records(db), anchors=read_anchors(anchors, CASE))
    assert report.ok and report.records_after_last_anchor == 4


def test_h_only_detection_reports_a_range_not_a_seq(written, tmp_path):
    db, anchors = written
    dst = tmp_path / "t.sqlite"
    tamper_copy(db, dst, case_id=CASE, seq=20, mode="edit", recompute=True)
    report = verify_records(CASE, records(dst), anchors=read_anchors(anchors, CASE))
    assert not report.ok
    assert report.first_bad_seq is None  # no record-level evidence
    assert report.suspect_range == (16, 23)  # after the last matching anchor (15), up to the first bad one


EXACT = [
    ("edit", False, "N", 5),
    ("delete", False, "N", 6),
    ("edit", True, "M", 5),
    ("delete", True, "M", 5),
    ("edit", True, "M", 0),
]


@pytest.mark.parametrize("mode,recompute,method,expected", EXACT)
def test_record_level_localisation_is_exact(written, tmp_path, mode, recompute, method, expected):
    db, _ = written
    seq = 0 if expected == 0 else 5
    dst = tmp_path / "t.sqlite"
    tamper_copy(db, dst, case_id=CASE, seq=seq, mode=mode, recompute=recompute)
    signer = HmacSigner(KEY) if method == "M" else None
    assert verify_records(CASE, records(dst), signer=signer).first_bad_seq == expected
