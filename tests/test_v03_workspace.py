"""v0.3 workspace: users and roles, cases, gates, skip approval, alerts, evidence, verification."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from incman.case.engine import CaseError
from incman.workspace.config import ConfigError, read_config
from incman.workspace.service import GateRefused, PermissionDenied, Workspace, WorkspaceError

FIX = Path(__file__).parent / "fixtures" / "alerts"
T0 = 1_780_000_000_000


class Clock:
    def __init__(self, t: int = T0) -> None:
        self.t = t

    def __call__(self) -> int:
        self.t += 1000
        return self.t


@pytest.fixture
def ws(tmp_path):
    w, token = Workspace.init(tmp_path / "ws", name="test", lead_id="lead", lead_name="Lead", clock=Clock())
    w.add_user("resp", name="Responder", role="responder", actor="lead")
    w.add_user("view", name="Viewer", role="viewer", actor="lead")
    w.add_user("lead2", name="Lead Two", role="lead", actor="lead")
    w.token = token
    yield w
    w.close()


def test_init_layout_and_permissions(ws):
    root = ws.root
    assert (root / "incman-workspace.json").stat().st_mode & 0o777 == 0o600
    assert (root / "keys" / "mac.key").stat().st_mode & 0o777 == 0o600
    assert len(list((root / "playbooks").glob("*.yaml"))) == 8
    cfg = read_config(root)
    assert ws.token not in (root / "incman-workspace.json").read_text()
    assert cfg.user("lead").check_token(ws.token) and not cfg.user("lead").check_token(ws.token + "x")
    with pytest.raises(WorkspaceError, match="already a workspace"):
        Workspace.init(root, name="x", lead_id="a", lead_name="a")


def test_roles(ws):
    with pytest.raises(PermissionDenied):
        ws.open_case(title="x", actor="view")
    with pytest.raises(PermissionDenied):
        ws.add_user("x", name="x", role="viewer", actor="resp")
    with pytest.raises(PermissionDenied):
        ws.open_case(title="x", actor="nobody")
    ws.set_user("resp", actor="lead", disabled=True)
    with pytest.raises(PermissionDenied, match="disabled"):
        ws.open_case(title="x", actor="resp")
    ws.set_user("lead2", actor="lead", disabled=True)
    with pytest.raises(WorkspaceError, match="at least one active lead"):
        ws.set_user("lead", actor="lead", role="viewer")


def test_case_flow_soft_gate_and_skip_approval(ws):
    cid = ws.open_case(title="Phish", actor="resp", playbook="phishing-account-compromise", severity="high")
    assert cid.startswith("IR-") and cid.endswith("-0001")
    ws.complete_step(cid, "validate-report", actor="resp")
    ws.move_phase(cid, "triage", actor="resp")
    with pytest.raises(GateRefused) as info:
        ws.move_phase(cid, "containment", actor="resp")
    assert info.value.unresolved == ("find-recipients",)
    # the warning itself is in the log
    assert ws.view(cid).events[-1].type == "gate_warning"
    ws.request_skip(cid, "find-recipients", actor="resp", reason="single recipient")
    with pytest.raises(PermissionDenied):
        ws.approve_skip(cid, "find-recipients", actor="resp")
    ws.approve_skip(cid, "find-recipients", actor="lead")
    ev = ws.view(cid).events[-1]
    assert ev.type == "step_skipped" and ev.actor == "resp" and ev.payload["approved_by"] == "lead" and "request_seq" in ev.payload
    ws.move_phase(cid, "containment", actor="resp")
    row = {r["id"]: r for r in ws.view(cid).step_rows()}["find-recipients"]
    assert row["status"] == "skipped" and row["approved_by"] == "lead"


def test_lead_cannot_approve_own_skip(ws):
    cid = ws.open_case(title="x", actor="lead", playbook="generic-incident")
    ws.request_skip(cid, "scope", actor="lead", reason="r")
    with pytest.raises(CaseError, match="other than the actor"):
        ws.approve_skip(cid, "scope", actor="lead")
    ws.reject_skip(cid, "scope", actor="lead2", reason="do it")
    assert ws.view_state(cid).skip_requests == {}


def test_hard_gate_and_close(ws):
    cid = ws.open_case(title="x", actor="lead", playbook="generic-incident", gate="hard")
    ws.complete_step(cid, "validate", actor="resp")
    ws.move_phase(cid, "triage", actor="resp")
    with pytest.raises(GateRefused, match="blocked"):
        ws.move_phase(cid, "containment", actor="resp", confirm=True)
    for step in ("scope", "preserve-evidence", "contain", "eradicate"):
        ws.complete_step(cid, step, actor="resp")
    for phase in ("containment", "eradication", "recovery", "post_incident"):
        ws.move_phase(cid, phase, actor="resp")
    with pytest.raises(PermissionDenied):
        ws.close_case(cid, actor="resp", summary="done")
    with pytest.raises(GateRefused):
        ws.close_case(cid, actor="lead", summary="done")
    ws.complete_step(cid, "lessons-learned", actor="lead")
    ws.close_case(cid, actor="lead", summary="done")
    assert ws.list_cases(status="closed")[0]["case_id"] == cid
    with pytest.raises(CaseError, match="closed"):
        ws.add_note(cid, "late", actor="lead")


def test_step_assignment_and_notes(ws):
    cid = ws.open_case(title="x", actor="lead", playbook="generic-incident")
    ws.assign_step(cid, "scope", "resp", actor="lead")
    with pytest.raises(PermissionDenied):
        ws.assign_step(cid, "scope", "view", actor="lead")
    ws.add_note(cid, "seen earlier", actor="resp", event_time=T0)
    with pytest.raises(WorkspaceError, match="future"):
        ws.add_note(cid, "x", actor="resp", event_time=T0 + 10**9)
    ws.set_fact(cid, "severity", "critical", actor="resp")
    with pytest.raises(WorkspaceError):
        ws.set_fact(cid, "severity", "apocalyptic", actor="resp")
    v = ws.view(cid)
    assert v.state.step_assignees == {"scope": "resp"} and v.severity == "critical"
    assert ws.list_cases()[0]["severity"] == "critical"


def test_alert_import_grouping_dedupe_and_evidence(ws):
    r = ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="resp", group_by="host", playbook="suspicious-host-activity")
    assert r.imported == 3 and len(r.opened) == 2 and sorted(r.cases.values()) == [1, 2]
    again = ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="resp", group_by="host")
    assert (again.imported, again.duplicates, again.opened) == (0, 3, [])
    cid = next(c for c, n in r.cases.items() if n == 2)
    v = ws.view(cid)
    alerts = v.alerts()
    assert [a.payload["alert"]["title"] for a in alerts] == ["Example Credential Dump Pattern", "Example Suspicious Service Install"]
    assert alerts[0].event_time < alerts[0].record_time  # alert time is when it happened
    assert v.severity == "critical"  # highest alert level
    (eid, item), = v.state.evidence.items()
    assert alerts[0].payload["alert"]["input_evidence"] == eid
    assert ws.evidence.verify_item(item["sha256"])
    assert ws.list_cases(query="ws01")[0]["alerts"] == 2
    into = ws.import_alerts(FIX / "hayabusa-synthetic.jsonl", actor="resp", case_id=cid, min_level="medium")
    assert (into.imported, into.filtered) == (2, 1) and ws.list_cases(query="ws01")[0]["alerts"] == 4


def test_import_limits_and_dry_run(ws):
    with pytest.raises(WorkspaceError, match="limit 1"):
        ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="resp", group_by="rule", max_cases=1)
    dry = ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="resp", group_by="rule", dry_run=True)
    assert dry.imported == 0 and len(dry.cases) == 3 and ws.case_ids() == []
    with pytest.raises(PermissionDenied):
        ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="view")


def test_evidence_and_custody(ws, tmp_path):
    cid = ws.open_case(title="x", actor="lead")
    f = tmp_path / "mem.raw"
    f.write_bytes(b"\x00" * 5000)
    ev = ws.add_evidence(cid, f, actor="resp", description="memory")
    assert ev.payload["evidence_id"] == "E001" and ev.payload["filename"] == "mem.raw"
    ws.transfer_evidence(cid, "E001", to="external-lab", actor="resp", reason="analysis")
    with pytest.raises(CaseError):
        ws.transfer_evidence(cid, "E001", to="external-lab", actor="resp", reason="again")
    stored = ws.evidence.path(ev.payload["sha256"])
    assert stored.stat().st_mode & 0o222 == 0  # read-only on disk


def test_verify_all_ok_then_tamper_detected(ws, tmp_path):
    cid = ws.open_case(title="x", actor="lead", playbook="generic-incident")
    ws.complete_step(cid, "validate", actor="resp")
    ws.add_note(cid, "original", actor="resp")
    report, note = ws.verify_case(cid)
    assert report.ok and note == "replay: OK" and report.anchors_checked >= 3 and report.macs_checked
    db = sqlite3.connect(ws.root / "cases.sqlite")
    db.execute("DROP TRIGGER events_no_update")
    body, = db.execute("SELECT body FROM events WHERE case_id=? AND seq=(SELECT MAX(seq) FROM events WHERE case_id=?)", (cid, cid)).fetchone()
    db.execute("UPDATE events SET body=? WHERE case_id=? AND body=?", (body.replace("original", "changed!"), cid, body))
    db.commit()
    db.close()
    fresh = Workspace(ws.root)
    report, _ = fresh.verify_case(cid)
    assert not report.ok and [f.code for f in report.findings] == ["hash_mismatch"]
    # an attacker who also recomputes the hash (A1) breaks the anchor and the HMAC
    db = sqlite3.connect(ws.root / "cases.sqlite")
    db.execute("DROP TRIGGER events_no_update")  # opening the workspace re-created it
    changed, = db.execute("SELECT body FROM events WHERE case_id=? AND seq=(SELECT MAX(seq) FROM events WHERE case_id=?)", (cid, cid)).fetchone()
    db.execute("UPDATE events SET hash=? WHERE case_id=? AND body=?", (hashlib.sha256(changed.encode()).hexdigest(), cid, changed))
    db.commit()
    db.close()
    report, _ = fresh.verify_case(cid)
    assert {f.code for f in report.findings} == {"mac_mismatch", "anchor_mismatch"}
    fresh.close()


def test_evidence_change_detected(ws, tmp_path):
    cid = ws.open_case(title="x", actor="lead")
    f = tmp_path / "a.bin"
    f.write_bytes(b"abc")
    ev = ws.add_evidence(cid, f, actor="lead")
    p = ws.evidence.path(ev.payload["sha256"])
    p.chmod(0o600)
    p.write_bytes(b"abd")
    report, _ = ws.verify_case(cid)
    assert [x.code for x in report.findings] == ["evidence_mismatch"]


def test_two_writers_interleave_and_stay_verifiable(ws):
    """Two Workspace objects on one directory stand in for the CLI and the web server."""
    cid = ws.open_case(title="x", actor="lead", playbook="generic-incident")
    other = Workspace(ws.root, clock=Clock(T0 + 50_000))
    for i in range(10):
        (ws if i % 2 else other).add_note(cid, f"note {i}", actor="resp")
    ws.complete_step(cid, "validate", actor="lead")  # ws's cache must catch up with other's events
    assert len(ws.view(cid).events) == len(other.view(cid).events)
    report, _ = ws.verify_case(cid)
    assert report.ok, report.findings
    other.close()


def test_wall_clock_going_backwards_keeps_log_valid(tmp_path):
    times = iter([T0, T0 + 5000, T0 + 6000, T0 - 60_000, T0 - 59_000, T0 - 58_000, T0 - 57_000, T0 - 56_000] + [T0 - 50_000] * 50)
    w, _ = Workspace.init(tmp_path / "w", name="t", lead_id="a", lead_name="a", clock=lambda: next(times))
    cid = w.open_case(title="x", actor="a")
    for i in range(3):
        w.add_note(cid, f"n{i}", actor="a")
    report, _ = w.verify_case(cid)
    assert report.ok, report.findings


def test_reindex_matches_live_index(ws):
    ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="resp", group_by="host", playbook="suspicious-host-activity")
    cid = ws.open_case(title="manual", actor="lead", severity="low")
    ws.complete_step(ws.case_ids()[0], "review-detections", actor="resp")
    before = {r["case_id"]: {k: v for k, v in r.items() if k != "anchored_at"} for r in ws.list_cases(status="all")}
    ws.reindex()
    after = {r["case_id"]: {k: v for k, v in r.items() if k != "anchored_at"} for r in ws.list_cases(status="all")}
    assert before == after and cid in after
    assert ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="resp").duplicates == 3


def test_playbook_edit_after_open_keeps_replay(ws):
    cid = ws.open_case(title="x", actor="lead", playbook="generic-incident")
    path = ws.root / "playbooks" / "generic-incident.yaml"
    path.write_text(path.read_text().replace("Validate the report or alert", "Changed name"))
    fresh = Workspace(ws.root)
    assert fresh.view(cid).playbook.step("validate").name == "Validate the report or alert"
    new = fresh.open_case(title="y", actor="lead", playbook="generic-incident")
    assert fresh.view(new).playbook.step("validate").name == "Changed name"
    fresh.close()


def test_config_errors(tmp_path):
    with pytest.raises(ConfigError, match="not an incman workspace"):
        Workspace(tmp_path)
    (tmp_path / "incman-workspace.json").write_text(json.dumps({"format": "incman-workspace/v1", "name": "x", "created_at": 1, "users": [{"id": "Bad Id", "name": "x", "role": "lead", "token_sha256": "0"}]}))
    with pytest.raises(ConfigError, match="invalid user id"):
        Workspace(tmp_path)


def test_anchor_file_rewritten_in_place_is_seen(ws):
    """Verification reads the anchor file every time; nothing from an earlier read is reused."""
    cid = ws.open_case(title="x", actor="lead")
    other = ws.open_case(title="y", actor="lead")
    ws.add_note(cid, "n", actor="lead")
    assert ws.verify_case(cid)[0].ok
    text = ws.anchor_path.read_text()
    lines = text.splitlines()
    i = max(n for n, line in enumerate(lines) if f'"case_id":"{cid}"' in line)
    h = lines[i].split('"hash":"')[1][:64]
    lines[i] = lines[i].replace(h, h[::-1])
    ws.anchor_path.write_text("\n".join(lines) + "\n")
    assert [f.code for f in ws.verify_case(cid)[0].findings] == ["anchor_mismatch"]
    by_case = {c: r.ok for c, r, _ in ws.verify_all()}
    assert by_case == {cid: False, other: True}
