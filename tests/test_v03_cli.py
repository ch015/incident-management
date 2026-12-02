"""v0.3 CLI: every command has --help, the exit code convention, and a full case from the command line."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from incman.cli import build_parser, main

FIX = Path(__file__).parent / "fixtures" / "alerts"


def _commands() -> list[str]:
    sub = next(a for a in build_parser()._actions if a.__class__.__name__ == "_SubParsersAction")
    return sorted(sub.choices)


@pytest.mark.parametrize("command", _commands())
def test_every_command_has_help(command, capsys):
    with pytest.raises(SystemExit) as info:
        main([command, "--help"])
    assert info.value.code == 0
    assert "usage: incman " + command in capsys.readouterr().out


@pytest.fixture
def wsdir(tmp_path, monkeypatch, capsys):
    d = tmp_path / "ws"
    assert main(["init", str(d), "--user", "lead", "--name", "Lead"]) == 0
    monkeypatch.setenv("INCMAN_WORKSPACE", str(d))
    monkeypatch.setenv("INCMAN_USER", "lead")
    assert main(["user", "add", "resp", "--role", "responder"]) == 0
    capsys.readouterr()
    return d


def run(capsys, *argv: str) -> tuple[int, str, str]:
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out, out.err


def test_exit_codes(wsdir, capsys, tmp_path):
    rc, out, _ = run(capsys, "alert", "import", str(FIX / "generic-ecs.ndjson"), "--playbook", "generic-incident", "--json")
    assert rc == 1  # two records rejected
    data = json.loads(out)
    assert data["imported"] == 3 and data["rejected"] == 2 and data["errors"][0]["line"] == 4
    cid = data["opened"][0]
    assert run(capsys, "case", "show", "NOPE-1")[0] == 2
    assert run(capsys, "alert", "import", str(tmp_path / "missing.json"))[0] == 2
    assert run(capsys, "step", "done", cid, "no-such-step")[0] == 2  # bad input
    assert run(capsys, "step", "done", cid, "validate")[0] == 0
    assert run(capsys, "step", "done", cid, "validate")[0] == 3  # engine rule: already completed
    run(capsys, "phase", cid, "next")
    rc, _, err = run(capsys, "phase", cid, "next")
    assert rc == 3 and "soft gate" in err
    rc, _, err = run(capsys, "case", "close", cid, "--summary", "x", "--as", "resp")
    assert rc == 3
    assert run(capsys, "phase", cid, "next", "--confirm")[0] == 0
    rc, out, _ = run(capsys, "ws", "verify", "--json")
    assert rc == 0 and json.loads(out)["failed"] == []
    rc, _, _ = run(capsys, "report", cid, "--fail-on-unverified", "--out", str(tmp_path / "r.md"))
    assert rc == 0 and (tmp_path / "r.md").read_text().startswith("# Incident report")
    # break the evidence bytes: verification FAILED -> 1
    store = next((wsdir / "evidence").iterdir())
    store.chmod(0o600)
    store.write_bytes(b"x")
    assert run(capsys, "ws", "verify")[0] == 1
    assert run(capsys, "report", cid, "--fail-on-unverified")[0] == 1


def test_full_case_cli(wsdir, capsys, tmp_path):
    rc, out, _ = run(capsys, "case", "open", "--title", "Leaked key", "--playbook", "cloud-access-key-exposure", "--severity", "high", "--json")
    cid = json.loads(out)["case_id"]
    steps = ["validate-exposure", "identify-principal", "deactivate-key", "preserve-audit-logs", "review-key-activity",
             "remove-secret-from-source", "lessons-learned"]
    run(capsys, "step", "assign", cid, "identify-principal", "resp")
    for target, todo in (("triage", steps[:1]), ("containment", steps[1:2]), ("eradication", steps[2:4]), ("recovery", steps[4:6]), ("post_incident", [])):
        for s in todo:
            assert run(capsys, "step", "done", cid, s, "--as", "resp")[0] == 0
        assert run(capsys, "phase", cid, target)[0] == 0, target
    assert run(capsys, "fact", cid, "key_used_by_attacker", "false")[0] == 0
    f = tmp_path / "cloudtrail.json"
    f.write_text('{"Records": []}')
    assert run(capsys, "evidence", "add", cid, str(f), "--description", "audit log export")[0] == 0
    assert run(capsys, "evidence", "transfer", cid, "E001", "--to", "resp", "--reason", "review")[0] == 0
    assert run(capsys, "note", cid, "key found in a public repository", "--at", "2026-01-02T03:04:05Z")[0] == 0
    run(capsys, "step", "done", cid, "lessons-learned")
    assert run(capsys, "case", "close", cid, "--summary", "key revoked, no misuse")[0] == 0
    rc, out, _ = run(capsys, "case", "list", "--status", "closed", "--json")
    assert [r["case_id"] for r in json.loads(out)] == [cid]
    assert run(capsys, "export", cid, "--out", str(tmp_path / "bundle"))[0] == 0
    rc, out, _ = run(capsys, "verify-bundle", str(tmp_path / "bundle"), "--mac-key-file", str(wsdir / "keys" / "mac.key"))
    assert rc == 0 and "replay OK" in out
    assert run(capsys, "evidence", "get", cid, "E001", "--out", str(tmp_path / "copy.json"))[0] == 0
    assert (tmp_path / "copy.json").read_text() == '{"Records": []}'
    rc, out, _ = run(capsys, "case", "timeline", cid, "--format", "json")
    assert rc == 0 and json.loads(out)[0]["event_time"] < json.loads(out)[-1]["event_time"]
    rc, out, _ = run(capsys, "playbook", "list")
    assert "cloud-access-key-exposure" in out
    rc, out, _ = run(capsys, "playbook", "show", "ransomware")
    assert rc == 0 and "restore-from-backups" in out
