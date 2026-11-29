import json

import pytest

from incman.cli import main
from incman.demo import sample_playbook_path

KEY_HEX = "ab" * 32


@pytest.fixture
def demo_dir(tmp_path):
    key = tmp_path / "k.hex"
    key.write_text(KEY_HEX)
    out = tmp_path / "demo"
    assert main(["demo", "--out", str(out), "--mac-key-file", str(key)]) == 0
    return out, key


def test_demo_writes_outputs(demo_dir, capsys):
    out, _ = demo_dir
    for name in ("case.sqlite", "anchors.jsonl", "events.jsonl", "timeline.json", "timeline.md", "timeline-summary.md", "summary.json"):
        assert (out / name).is_file()
    assert not (out / "verifier.key").exists()  # key came from --mac-key-file
    assert json.loads((out / "summary.json").read_text())["verify_ok"] is True


def test_demo_refuses_to_overwrite_without_force(demo_dir, capsys):
    out, key = demo_dir
    assert main(["demo", "--out", str(out), "--mac-key-file", str(key)]) == 2
    assert "already holds demo output" in capsys.readouterr().err
    assert main(["demo", "--out", str(out), "--mac-key-file", str(key), "--force"]) == 0


def test_demo_generates_a_private_key_when_none_given(tmp_path, monkeypatch):
    monkeypatch.delenv("INCMAN_MAC_KEY", raising=False)
    out = tmp_path / "d"
    assert main(["demo", "--out", str(out)]) == 0
    key = out / "verifier.key"
    assert key.stat().st_mode & 0o777 == 0o600


def test_verify_ok_and_tampered(demo_dir, tmp_path, capsys):
    out, key = demo_dir
    db, anchors = str(out / "case.sqlite"), str(out / "anchors.jsonl")
    assert main(["verify", db, "--case", "case-demo-7", "--anchors", anchors, "--mac-key-file", str(key)]) == 0
    assert "OK" in capsys.readouterr().out
    bad = str(tmp_path / "bad.sqlite")
    assert main(["tamper", db, "--out", bad, "--case", "case-demo-7", "--seq", "3", "--mode", "edit", "--recompute"]) == 0
    assert main(["verify", bad, "--case", "case-demo-7"]) == 0  # A1 without anchors: not detectable
    capsys.readouterr()
    assert main(["verify", bad, "--case", "case-demo-7", "--anchors", anchors, "--json"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False and {f["code"] for f in report["findings"]} == {"anchor_mismatch"}


def test_verify_json_output(demo_dir, capsys):
    out, _ = demo_dir
    assert main(["verify", str(out / "case.sqlite"), "--case", "case-demo-7", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True and data["records"] > 0


def test_env_key_and_placeholder_rejected(demo_dir, monkeypatch, capsys):
    out, _ = demo_dir
    db = str(out / "case.sqlite")
    monkeypatch.setenv("INCMAN_MAC_KEY", KEY_HEX)
    assert main(["verify", db, "--case", "case-demo-7"]) == 0
    monkeypatch.setenv("INCMAN_MAC_KEY", "REPLACE_ME_NOT_A_REAL_KEY")
    assert main(["verify", db, "--case", "case-demo-7"]) == 2
    assert "hex" in capsys.readouterr().err


def test_timeline_and_export(demo_dir, capsys):
    out, _ = demo_dir
    db = str(out / "case.sqlite")
    assert main(["timeline", db, "--case", "case-demo-7", "--summary"]) == 0
    text = capsys.readouterr().out
    assert "soft gate warned containment -> eradication" in text and "note:" not in text
    assert main(["timeline", db, "--case", "case-demo-7", "--format", "json"]) == 0
    assert isinstance(json.loads(capsys.readouterr().out), list)
    assert main(["export-log", db, "--case", "case-demo-7"]) == 0
    assert capsys.readouterr().out.count("\n") == json.loads((out / "summary.json").read_text())["events"]


def test_missing_case_and_db(demo_dir, tmp_path, capsys):
    out, _ = demo_dir
    assert main(["verify", str(out / "case.sqlite"), "--case", "nope"]) == 2
    assert main(["verify", str(tmp_path / "missing.sqlite"), "--case", "x"]) == 2  # error, not FAILED


def test_playbook_commands(tmp_path, capsys):
    assert main(["playbook", "validate", str(sample_playbook_path())]) == 0
    assert "12 steps" in capsys.readouterr().out
    assert main(["playbook", "show", str(sample_playbook_path())]) == 0
    assert capsys.readouterr().out.splitlines()[0].startswith(" 1. [detection]")
    bad = tmp_path / "bad.yaml"
    bad.write_text("format: incman-playbook/v0\nid: x\n")
    assert main(["playbook", "validate", str(bad)]) == 2
