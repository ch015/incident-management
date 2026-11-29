"""Regression tests for IMPL-REVIEW I-M1, I-m3, I-m4, I-m6.

Read-only commands must not write to the file they inspect, must work on
read-only files, and must keep exit codes distinct: 0 OK, 1 FAILED, 2 error.
"""

import hashlib
import sqlite3

import pytest

from incman.cli import main
from incman.core.store import EventStore, StoreError

KEY_HEX = "cd" * 32
CASE = "case-demo-7"


@pytest.fixture
def demo(tmp_path):
    key = tmp_path / "k.hex"
    key.write_text(KEY_HEX)
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out), "--mac-key-file", str(key)]) == 0
    return out, key


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_verify_does_not_modify_a_tampered_copy(demo, tmp_path):
    out, _ = demo
    bad = tmp_path / "t.sqlite"
    assert main(["tamper", str(out / "case.sqlite"), "--out", str(bad), "--case", CASE, "--seq", "5", "--mode", "edit"]) == 0
    before = digest(bad)
    assert main(["verify", str(bad), "--case", CASE]) == 1
    assert main(["timeline", str(bad), "--case", CASE]) in (0, 2)
    assert main(["export-log", str(bad), "--case", CASE]) in (0, 2)
    assert digest(bad) == before
    with sqlite3.connect(bad) as db:
        assert db.execute("select count(*) from sqlite_master where type='trigger'").fetchone()[0] == 0


def test_verify_works_on_a_read_only_file(demo, tmp_path):
    out, _ = demo
    ro = tmp_path / "ro.sqlite"
    ro.write_bytes((out / "case.sqlite").read_bytes())
    ro.chmod(0o444)
    try:
        assert main(["verify", str(ro), "--case", CASE]) == 0
        assert main(["timeline", str(ro), "--case", CASE]) == 0
    finally:
        ro.chmod(0o644)


def test_non_incman_sqlite_is_an_error_and_untouched(tmp_path, capsys):
    other = tmp_path / "other.sqlite"
    with sqlite3.connect(other) as db:
        db.execute("create table t (x)")
    before = digest(other)
    assert main(["verify", str(other), "--case", CASE]) == 2
    assert digest(other) == before
    assert "not an incman event store" in capsys.readouterr().err


def test_readonly_store_refuses_append(demo):
    out, _ = demo
    with EventStore(out / "case.sqlite", readonly=True) as s:
        with pytest.raises(StoreError):
            s.append(CASE, "x", "a1", {}, record_time=10**13)


def test_missing_db_is_exit_2(tmp_path):
    assert main(["verify", str(tmp_path / "missing.sqlite"), "--case", "x"]) == 2


def test_missing_anchor_file_is_exit_2(demo, tmp_path, capsys):
    out, _ = demo
    assert main(["verify", str(out / "case.sqlite"), "--case", CASE, "--anchors", str(tmp_path / "nope.jsonl")]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_all_records_deleted_but_anchored_is_failed_not_missing(demo, tmp_path, capsys):
    out, _ = demo
    bad = tmp_path / "empty.sqlite"
    assert main(["tamper", str(out / "case.sqlite"), "--out", str(bad), "--case", CASE, "--seq", "0", "--mode", "truncate"]) == 0
    assert main(["verify", str(bad), "--case", CASE, "--anchors", str(out / "anchors.jsonl")]) == 1
    assert "anchor_beyond_log" in capsys.readouterr().out
    assert main(["verify", str(bad), "--case", CASE]) == 2  # no records and no anchors: nothing to verify


def test_export_log_unknown_case_is_exit_2(demo):
    out, _ = demo
    assert main(["export-log", str(out / "case.sqlite"), "--case", "nope"]) == 2
