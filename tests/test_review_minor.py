"""Regression tests for IMPL-REVIEW minor items (I-m5, I-m7, I-m8, I-m10, I-m13, I-m14)."""

import tomllib
from pathlib import Path

import pytest

from incman.case.engine import CaseError
from incman.case.phases import Phase
from incman.cli import main
from incman.playbook.model import parse_playbook

from .conftest import open_case

ROOT = Path(__file__).resolve().parent.parent


def test_m5_demo_uses_env_key_like_verify(tmp_path, monkeypatch):
    monkeypatch.setenv("INCMAN_MAC_KEY", "12" * 32)
    out = tmp_path / "d"
    assert main(["demo", "--out", str(out)]) == 0
    assert not (out / "verifier.key").exists()
    assert main(["verify", str(out / "case.sqlite"), "--case", "case-demo-7"]) == 0  # HMAC from the same env key


def _pb(pid):
    return {
        "format": "incman-playbook/v0",
        "id": pid,
        "name": "n",
        "steps": [{"id": "s", "name": "s", "phase": "triage", "weight": 9}],
    }


def test_m7_in_memory_playbooks_get_distinct_hashes():
    a, b = parse_playbook(_pb("pb-a")), parse_playbook(_pb("pb-b"))
    assert a.sha256 != b.sha256
    assert parse_playbook(_pb("pb-a")).sha256 == a.sha256


def test_m8_approver_differing_only_in_case_or_space_is_the_actor(store, small_playbook):
    e = open_case(store, small_playbook, gate="hard")
    e.request_transition(Phase.TRIAGE, actor="a1")
    for approver in ("A1", " a1 "):
        with pytest.raises(CaseError):
            e.skip_step("triage-a", actor="a1", reason="r", approved_by=approver)


def test_m10_demo_timeline_md_shows_the_back_dated_note(tmp_path):
    key = tmp_path / "k"
    key.write_text("34" * 32)
    out = tmp_path / "d"
    assert main(["demo", "--out", str(out), "--mac-key-file", str(key)]) == 0
    full = (out / "timeline.md").read_text()
    assert "Back-dated entry" in full
    assert "Back-dated entry" not in (out / "timeline-summary.md").read_text()


def test_m13_tamper_help_names_k7(capsys):
    with pytest.raises(SystemExit):
        main(["tamper", "--help"])
    out = capsys.readouterr().out
    assert "K7" in out and "--seq 0" in out


def test_m14_sdist_contents_are_explicit_and_local_venvs_ignored():
    cfg = tomllib.loads((ROOT / "pyproject.toml").read_text())
    include = cfg["tool"]["hatch"]["build"]["targets"]["sdist"]["include"]
    assert "/src" in include and "/tests" in include
    assert not any("venv" in p for p in include)
    assert ".venv*/" in (ROOT / ".gitignore").read_text().splitlines()
