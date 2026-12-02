"""Case bundles, backups and restore (v0.3).

A **bundle** (``incman export``) is a directory a third party can check
without the workspace::

    manifest.json      case id, head hash, incman version, SHA-256 of every file
    records.jsonl      the stored rows: {"case_id","seq","body","hash","mac"}; body is the exact JCS text
    anchors.jsonl      the H anchor lines of this case, verbatim
    playbook.yaml      exact bytes the case was opened with (if any)
    evidence/<sha256>  evidence bytes (unless --no-evidence)
    report.md / report.html / report.json
    verify_bundle.py   standalone verifier (standard library only)
    README.txt

A **backup** (``incman backup``) is a tar.gz of the whole workspace with a
consistent SQLite copy (SQLite backup API, safe while the server runs). The
HMAC key is left out unless ``--include-keys``.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import sqlite3
import tarfile
import tempfile
from importlib.resources import files
from pathlib import Path
from typing import Any

from .. import __version__
from ..case.state import replay
from ..core.anchor import parse_hex_key
from ..core.event import Event
from ..playbook.model import parse_playbook_bytes
from .service import Workspace, WorkspaceError

BUNDLE_README = """incman case bundle

Check it without installing incman (Python 3.10+ standard library only):

    python3 verify_bundle.py .                      # uses the anchors in this bundle
    python3 verify_bundle.py . --anchors /path/to/trusted/anchors.jsonl --mac-key-file /path/to/mac.key

With incman installed, `incman verify-bundle DIR` also replays the playbook
rules (gates, skip approvals).

The anchors and the manifest in this directory travel with the log, so on
their own they only show the bundle is internally consistent. Compare with an
anchor file kept elsewhere for a check that someone who rewrote the whole
bundle cannot pass.
"""


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(1 << 20):
            h.update(block)
    return h.hexdigest()


def export_case(ws: Workspace, case_id: str, out: str | Path, *, include_evidence: bool = True) -> dict[str, Any]:
    from ..report import build_report, to_html, to_json, to_markdown

    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise WorkspaceError(f"{out} exists and is not empty")
    records = ws.store.raw_records(case_id)
    if not records:
        raise WorkspaceError(f"no case {case_id!r}")
    out.mkdir(parents=True, exist_ok=True)
    with (out / "records.jsonl").open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps({"case_id": r.case_id, "seq": r.seq, "body": r.body, "hash": r.hash, "mac": r.mac}, ensure_ascii=False) + "\n")
    lines = []
    if ws.anchor_path.exists():
        with ws.anchor_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                try:
                    if json.loads(line).get("case_id") == case_id:
                        lines.append(line if line.endswith("\n") else line + "\n")
                except json.JSONDecodeError:
                    continue
    (out / "anchors.jsonl").write_text("".join(lines), encoding="utf-8")
    first = json.loads(records[0].body)
    sha = first.get("payload", {}).get("playbook_sha256") if first.get("type") == "case_opened" else None
    if sha:
        shutil.copyfile(ws.used_playbook_path(sha), out / "playbook.yaml")
    view = ws.view(case_id)
    if include_evidence:
        (out / "evidence").mkdir()
        for item in view.state.evidence.values():
            target = out / "evidence" / item["sha256"]
            if not target.exists():
                src = ws.evidence.path(item["sha256"])
                if src.exists():
                    shutil.copyfile(src, target)
    report = build_report(ws, case_id)
    (out / "report.md").write_text(to_markdown(report), encoding="utf-8")
    (out / "report.html").write_text(to_html(report), encoding="utf-8")
    (out / "report.json").write_text(to_json(report), encoding="utf-8")
    (out / "verify_bundle.py").write_bytes(Path(str(files("incman") / "bundle_verify.py")).read_bytes())
    (out / "README.txt").write_text(BUNDLE_README, encoding="utf-8")
    manifest = {
        "format": "incman-bundle/v1",
        "case_id": case_id,
        "incman_version": __version__,
        "exported_at": ws.now(),
        "records": len(records),
        "head_seq": records[-1].seq,
        "head_hash": records[-1].hash,
        "playbook_sha256": sha,
        "evidence_included": include_evidence,
        "hmac": records[-1].mac is not None,
        "files": {
            str(p.relative_to(out)): _sha(p)
            for p in sorted(out.rglob("*"))
            if p.is_file() and p.name not in ("manifest.json",)
        },
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_bundle_full(bundle: str | Path, *, anchors: str | Path | None = None, key_file: str | Path | None = None) -> dict[str, Any]:
    """The standalone checks plus a strict replay of the playbook rules."""
    from ..bundle_verify import verify_bundle

    bundle = Path(bundle)
    if not (bundle / "manifest.json").is_file() or not (bundle / "records.jsonl").is_file():
        raise WorkspaceError(f"{bundle} is not an incman bundle (manifest.json and records.jsonl required)")
    key = parse_hex_key(Path(key_file).read_text(encoding="utf-8")) if key_file else None
    result = verify_bundle(bundle, anchors_path=Path(anchors) if anchors else None, key=key)
    pb = None
    if (bundle / "playbook.yaml").is_file():
        pb = parse_playbook_bytes((bundle / "playbook.yaml").read_bytes(), "playbook.yaml")
    malformed = any(f["code"] in ("malformed", "not_canonical") for f in result["findings"])
    if malformed:
        result["replay"] = "skipped: malformed records"
        return result
    events = []
    for line in (bundle / "records.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            rec = json.loads(line)
            events.append(Event.from_body(json.loads(rec["body"]), rec["hash"], rec.get("mac")))
    try:
        state = replay(result["case_id"], events, pb)
    except ValueError as exc:
        result["findings"].append({"code": "replay:playbook", "seq": None, "detail": str(exc)})
        result["ok"] = False
        result["replay"] = "failed"
        return result
    for seq, code in state.violations:
        result["findings"].append({"code": f"replay:{code}", "seq": seq, "detail": "engine rule broken in the recorded log"})
    if state.violations:
        result["ok"] = False
    result["replay"] = "OK" if not state.violations else f"{len(state.violations)} violation(s)"
    return result


def backup(ws: Workspace, out: str | Path, *, include_keys: bool = False) -> dict[str, Any]:
    out = Path(out)
    if out.exists():
        raise WorkspaceError(f"{out} exists; choose a new file name")
    with tempfile.TemporaryDirectory() as tmp:
        snap = Path(tmp) / "cases.sqlite"
        dst = sqlite3.connect(snap)
        with ws._lock:
            ws.store.connection.backup(dst)
        dst.close()
        members: list[tuple[Path, str]] = [(snap, "cases.sqlite"), (ws.root / "incman-workspace.json", "incman-workspace.json")]
        anchor_rel = "anchors/anchors.jsonl"
        if ws.anchor_path.exists():
            try:
                anchor_rel = str(ws.anchor_path.relative_to(ws.root))
            except ValueError:
                anchor_rel = "anchors/external-anchors.jsonl"
            members.append((ws.anchor_path, anchor_rel))
        for sub in ("evidence", "playbooks"):
            for p in sorted((ws.root / sub).rglob("*")):
                if p.is_file() and not p.name.startswith(".incoming-"):
                    members.append((p, str(p.relative_to(ws.root))))
        if include_keys and ws.config.mac_key_path:
            key = ws._resolve(ws.config.mac_key_path)
            members.append((key, "keys/mac.key"))
        manifest = {
            "format": "incman-backup/v1", "incman_version": __version__, "created_at": ws.now(), "workspace": ws.config.name,
            "keys_included": include_keys, "cases": len(ws.case_ids()),
            "files": {name: _sha(path) for path, name in members},
        }
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as tar:
            for path, name in members:
                tar.add(path, arcname=name, recursive=False)
            data = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
            info = tarfile.TarInfo("backup-manifest.json")
            info.size, info.mode = len(data), 0o600
            tar.addfile(info, io.BytesIO(data))
    return manifest


def restore(archive: str | Path, to: str | Path) -> dict[str, Any]:
    to = Path(to)
    if to.exists() and any(to.iterdir()):
        raise WorkspaceError(f"{to} exists and is not empty")
    to.mkdir(parents=True, exist_ok=True)
    os.chmod(to, 0o700)
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(to, filter="data")  # refuses absolute paths, .. and links out of the target
    manifest = json.loads((to / "backup-manifest.json").read_text(encoding="utf-8"))
    for name, digest in manifest["files"].items():
        if _sha(to / name) != digest:
            raise WorkspaceError(f"restored file {name} does not match the backup manifest")
    for sub in ("keys", "anchors", "evidence", "playbooks/.used"):
        (to / sub).mkdir(parents=True, exist_ok=True)
    cfg = json.loads((to / "incman-workspace.json").read_text(encoding="utf-8"))
    if "anchors/external-anchors.jsonl" in manifest["files"]:
        cfg["anchor_path"] = "anchors/external-anchors.jsonl"
    if not manifest["keys_included"] and cfg.get("mac_key_path") and not (to / cfg["mac_key_path"]).exists():
        manifest["warning"] = f"HMAC key not in the backup: copy it to {to / cfg['mac_key_path']} before using the workspace"
    (to / "incman-workspace.json").write_text(json.dumps(cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest
