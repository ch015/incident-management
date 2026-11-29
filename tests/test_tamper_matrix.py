"""Verifier vs. the expected detection matrix (DESIGN.md §5.5), partial.

v0.1 covers K1 (edit), K2 (delete), K7 (full rewrite) and K9 (tail
truncation) for attackers A0 (no recomputation) and A1 (recomputes the
chain), under anchors N, H and M. The full K1–K9 × A0–A2 injector is v0.4.
"""

import pytest

from incman.core.anchor import HeadAnchorSink, HmacSigner, read_anchors
from incman.core.store import EventStore
from incman.core.tamper import TamperError, tamper_copy
from incman.core.verify import verify_records

from .conftest import T0

KEY = bytes(range(32))
CASE = "case-m"


@pytest.fixture
def written(tmp_path):
    """20 records, H anchor every 8 plus a final checkpoint, HMAC on every record."""
    db, anchors = tmp_path / "src.sqlite", tmp_path / "anchors.jsonl"
    sink = HeadAnchorSink(anchors, interval=8)
    with EventStore(db, mac=HmacSigner(KEY), observers=[sink]) as s:
        events = [s.append(CASE, "note_added", "a1", {"i": i}, record_time=T0 + i) for i in range(20)]
    sink.checkpoint(events[-1])
    return db, anchors


def detected(db, anchors, method):
    with EventStore(db) as s:
        records = s.raw_records(CASE)
    if method == "N":
        report = verify_records(CASE, records)
    elif method == "H":
        report = verify_records(CASE, records, anchors=read_anchors(anchors, CASE))
    else:
        report = verify_records(CASE, records, signer=HmacSigner(KEY))
    return not report.ok, report


# (mode, recompute, seq) -> expected detection under N, H, M.
MATRIX = [
    ("K1 edit, A0", "edit", False, 5, {"N": True, "H": True, "M": True}),
    ("K2 delete, A0", "delete", False, 5, {"N": True, "H": True, "M": True}),
    ("K1 edit, A1", "edit", True, 5, {"N": False, "H": True, "M": True}),
    ("K2 delete, A1", "delete", True, 5, {"N": False, "H": True, "M": True}),
    ("K7 full rewrite, A1", "edit", True, 0, {"N": False, "H": True, "M": True}),
    ("K9 truncate before last anchor", "truncate", True, 12, {"N": False, "H": True, "M": False}),
]


@pytest.mark.parametrize("label,mode,recompute,seq,expected", MATRIX, ids=[m[0] for m in MATRIX])
@pytest.mark.parametrize("method", ["N", "H", "M"])
def test_matrix_cell(written, tmp_path, label, mode, recompute, seq, expected, method):
    src, anchors = written
    dst = tmp_path / "tampered.sqlite"
    tamper_copy(src, dst, case_id=CASE, seq=seq, mode=mode, recompute=recompute)
    hit, report = detected(dst, anchors, method)
    assert hit is expected[method], report.findings
    if hit and method != "H":
        assert report.first_bad_seq in (seq, seq + 1)  # localisation


def test_after_last_anchor_is_invisible_to_h(tmp_path):
    """Footnote ①/⑥: changes after the last anchor look like method N."""
    db, anchors = tmp_path / "src.sqlite", tmp_path / "anchors.jsonl"
    with EventStore(db, observers=[HeadAnchorSink(anchors, interval=8)]) as s:
        for i in range(12):
            s.append(CASE, "note_added", "a1", {"i": i}, record_time=T0 + i)
    for mode in ("edit", "truncate"):
        dst = tmp_path / f"{mode}.sqlite"
        tamper_copy(db, dst, case_id=CASE, seq=10, mode=mode, recompute=True)
        hit, _ = detected(dst, anchors, "H")
        assert hit is False


def test_tamper_refuses_to_overwrite(written, tmp_path):
    src, _ = written
    with pytest.raises(TamperError):
        tamper_copy(src, src, case_id=CASE, seq=1, mode="edit", recompute=False)
    with pytest.raises(TamperError):
        tamper_copy(src, tmp_path / "x.sqlite", case_id=CASE, seq=99, mode="edit", recompute=False)
