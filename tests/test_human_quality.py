"""T3b collection tool and the human-judgment quality tools (DESIGN.md §5.4, §6.8, §7.4)."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pytest

from incman.cli import main
from incman.human.tabletop import SessionError, parse_command, run_session
from incman.scoring.quality import cohen_kappa, matcher_accuracy, truth_agreement, weighted_kappa

ROOT = Path(__file__).resolve().parents[1]

SCRIPT = """steps
done confirm-alert
move triage
done scope-mailboxes
done classify-severity
move containment
done preserve-mail-logs
done reset-credentials
move eradication
done revoke-sessions
move eradication
done remove-forwarding-rules
move recovery
done restore-access
timeline 12 forwarding rule alert
move post_incident
done write-review
close exercise done
"""


def _session(tmp_path, condition="C1-soft", script=SCRIPT, **kw):
    out = io.StringIO()
    res = run_session(ROOT, family="s01-phishing-mailbox", variant_index=5, condition=condition, participant=kw.get("participant", "P01"),
                      consent_recorded=kw.get("consent", True), out=tmp_path / "s", stdin=io.StringIO(script), stdout=out)
    return res, out.getvalue()


def test_scripted_session_writes_log_score_and_pseudonymous_metadata(tmp_path):
    res, shown = _session(tmp_path)
    assert res["session"]["ended_by"] == "closed"
    assert "soft gate: open critical steps: revoke-sessions" in shown
    meta = json.loads((tmp_path / "s" / "session.json").read_text(encoding="utf-8"))
    assert meta["participant"] == "P01" and "has not been run" in meta["study_status"]
    assert (tmp_path / "s" / "events.jsonl").exists()
    assert res["score"]["critical_omission_run"] is False


def test_consent_and_pseudonym_are_required(tmp_path):
    with pytest.raises(SessionError, match="consent"):
        _session(tmp_path, consent=False)
    with pytest.raises(SessionError, match="pseudonymous"):
        _session(tmp_path, participant="Alice")


def test_end_of_input_ends_the_session(tmp_path):
    res, _ = _session(tmp_path, script="done confirm-alert\n")
    assert res["session"]["ended_by"] == "responder_stopped"


def test_command_parser():
    assert parse_command("did Reset the passwords") == ("record_action", {"text": "Reset the passwords"})
    assert parse_command("fact mail_deleted=true") == ("set_fact", {"name": "mail_deleted", "value": True})
    assert parse_command("move containment confirm") == ("move_to_phase", {"phase": "containment", "confirm": True})
    with pytest.raises(SessionError):
        parse_command("done")


def test_kappas_and_truth_agreement():
    assert cohen_kappa(["a", "b", "a", "b"], ["a", "b", "a", "b"]) == 1.0
    assert cohen_kappa(["a", "a", "b", "b"], ["a", "b", "a", "b"]) == 0.0
    assert weighted_kappa([1, 3, 9, 9], [1, 3, 9, 9]) == 1.0
    a = {"steps": {"x": {"weight": 9}, "y": {"weight": 3}, "z": {"weight": 1}}, "precedence": [["x", "y"]]}
    b = {"steps": {"x": {"weight": 9}, "y": {"weight": 9}, "w": {"weight": 1}}, "precedence": [["x", "y"]]}
    r = truth_agreement(a, b)
    assert r["jaccard"] == pytest.approx(2 / 4) and r["precedence_kappa"] == 1.0 and r["only_a"] == ["z"]


def test_judging_sheet_round_trip(tmp_path, capsys):
    _session(tmp_path, condition="B1", script="did Confirm the forwarding-rule alert is a true positive\ndid looked around\nclose x\n")
    assert main(["quality", "sheet", str(tmp_path / "s"), "--out", str(tmp_path / "sheet.csv"), "--root", str(ROOT)]) == 0
    rows = list(csv.DictReader((tmp_path / "sheet.csv").open(encoding="utf-8")))
    assert [r["matcher_steps"] for r in rows] == ["confirm-alert", "none"]
    assert matcher_accuracy(rows) == {"judged_items": 0, "status": "no judgments yet"}
    for r in rows:
        r["judge_1"] = r["judge_2"] = r["matcher_steps"]
    acc = matcher_accuracy(rows)
    assert acc["by_condition"]["B1"]["precision"] == 1.0 and acc["by_condition"]["B1"]["recall"] == 1.0
