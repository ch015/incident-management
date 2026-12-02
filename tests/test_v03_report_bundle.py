"""v0.3 reports, case bundles, the standalone verifier, backup and restore."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import rfc8785
from hypothesis import given, settings
from hypothesis import strategies as st

from incman.bundle_verify import jcs, verify_bundle
from incman.report import build_report, to_html, to_json, to_markdown
from incman.workspace.portable import backup, export_case, restore, verify_bundle_full
from incman.workspace.service import Workspace, WorkspaceError

FIX = Path(__file__).parent / "fixtures" / "alerts"


@pytest.fixture
def case(tmp_path):
    ws, _ = Workspace.init(tmp_path / "ws", name="report-test", lead_id="lead", lead_name="Lead")
    ws.add_user("resp", name="R", role="responder", actor="lead")
    r = ws.import_alerts(FIX / "chainsaw-synthetic.jsonl", actor="resp", playbook="suspicious-host-activity",
                         title="<script>alert(1)</script> | pipe")
    cid = r.opened[0]
    ws.complete_step(cid, "review-detections", actor="resp", note="looked | at <b>it</b>")
    ws.move_phase(cid, "triage", actor="resp")
    ev_file = tmp_path / "triage.zip"
    ev_file.write_bytes(b"PK\x03\x04 synthetic")
    ws.add_evidence(cid, ev_file, actor="resp", description="triage package")
    ws.transfer_evidence(cid, "E002", to="lead", actor="resp", reason="review")
    yield ws, cid
    ws.close()


def test_report_contents(case):
    ws, cid = case
    r = build_report(ws, cid)
    assert r["verification"]["ok"] and r["alerts"]["count"] == 3
    assert r["case"]["playbook"]["id"] == "suspicious-host-activity"
    assert [e["id"] for e in r["evidence"]] == ["E001", "E002"] and r["evidence"][1]["custodian"] == "lead"
    assert r["milestones"]["time_to_triage"] is not None and r["milestones"]["time_to_close"] is None
    assert "decide-true-positive" in r["open_critical"]
    json.loads(to_json(r))
    md = to_markdown(r)
    assert "&lt;script&gt;" in md and "\\| pipe" in md and "Integrity:** OK" in md
    html = to_html(r)
    assert "<script>alert" not in html and "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "default-src 'none'" in html and "<script" not in html


def test_bundle_roundtrip_and_tamper(case, tmp_path):
    ws, cid = case
    out = tmp_path / "bundle"
    m = export_case(ws, cid, out)
    assert m["records"] == len(ws.view(cid).events) and (out / "verify_bundle.py").is_file()
    key = ws.root / "keys" / "mac.key"
    full = verify_bundle_full(out, key_file=key)
    assert full["ok"] and full["replay"] == "OK" and full["hmac_checked"] and full["evidence_checked"] == 2
    # standalone, in a separate interpreter with only the bundle on disk
    p = subprocess.run([sys.executable, "-I", str(out / "verify_bundle.py"), str(out), "--mac-key-file", str(key), "--json"],
                       capture_output=True, text=True, check=False)
    assert p.returncode == 0, p.stderr
    assert json.loads(p.stdout)["ok"]

    def tampered(edit) -> dict:
        copy = tmp_path / f"t{len(list(tmp_path.iterdir()))}"
        import shutil

        shutil.copytree(out, copy)
        edit(copy)
        return verify_bundle(copy, key=bytes.fromhex(key.read_text().strip()))

    def edit_body(d: Path) -> None:
        lines = (d / "records.jsonl").read_text().splitlines()
        rec = json.loads(lines[3])
        rec["body"] = rec["body"].replace("resp", "resq")
        lines[3] = json.dumps(rec)
        (d / "records.jsonl").write_text("\n".join(lines) + "\n")

    codes = {f["code"] for f in tampered(edit_body)["findings"]}
    assert {"hash_mismatch", "bundle_file_changed"} <= codes

    def drop_last(d: Path) -> None:
        lines = (d / "records.jsonl").read_text().splitlines()
        (d / "records.jsonl").write_text("\n".join(lines[:-1]) + "\n")

    assert "anchor_beyond_log" in {f["code"] for f in tampered(drop_last)["findings"]}

    def change_evidence(d: Path) -> None:
        f = next((d / "evidence").iterdir())
        f.chmod(0o600)
        f.write_bytes(b"changed")

    assert "evidence_mismatch" in {f["code"] for f in tampered(change_evidence)["findings"]}
    assert not verify_bundle(out, anchors_path=tmp_path / "missing.jsonl")["ok"]  # no trusted anchors -> anchor_none


def test_export_refuses_non_empty_dir(case, tmp_path):
    ws, cid = case
    d = tmp_path / "x"
    d.mkdir()
    (d / "f").write_text("x")
    with pytest.raises(WorkspaceError):
        export_case(ws, cid, d)


_json = st.recursive(
    st.one_of(st.booleans(), st.integers(min_value=-(2**53) + 1, max_value=2**53 - 1), st.text(max_size=20)),
    lambda inner: st.one_of(st.lists(inner, max_size=4), st.dictionaries(st.text(max_size=8), inner, max_size=4)),
    max_leaves=12,
)


@settings(max_examples=300, deadline=None)
@given(_json)
def test_standalone_jcs_matches_rfc8785(value):
    try:
        ref = rfc8785.dumps(value)
    except Exception:  # noqa: BLE001 - the reference refuses some strings (lone surrogates); so must we
        with pytest.raises(Exception):
            jcs(value).encode("utf-8")
        return
    assert jcs(value).encode("utf-8") == ref


def test_backup_restore_roundtrip(case, tmp_path):
    ws, cid = case
    m = backup(ws, tmp_path / "b.tgz")
    assert not m["keys_included"] and "keys/mac.key" not in m["files"]
    with pytest.raises(WorkspaceError):
        backup(ws, tmp_path / "b.tgz")
    restored = restore(tmp_path / "b.tgz", tmp_path / "r")
    assert "warning" in restored
    (tmp_path / "r" / "keys" / "mac.key").write_text((ws.root / "keys" / "mac.key").read_text())
    with Workspace(tmp_path / "r") as again:
        assert [r.ok for _, r, _ in again.verify_all()] == [True]
        assert again.view(cid).events[-1].hash == ws.view(cid).events[-1].hash
    full = backup(ws, tmp_path / "k.tgz", include_keys=True)
    assert "keys/mac.key" in full["files"]


def test_restore_refuses_path_traversal(tmp_path):
    bad = tmp_path / "evil.tgz"
    with tarfile.open(bad, "w:gz") as tar:
        data = b"x"
        info = tarfile.TarInfo("../escaped.txt")
        info.size = 1
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(tarfile.TarError):
        restore(bad, tmp_path / "out")
    assert not (tmp_path / "escaped.txt").exists()
