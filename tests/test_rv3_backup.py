"""Review v0.3: V3-M2 (backup while another process writes; failed restore cleans up)."""

from __future__ import annotations

import io
import subprocess
import sys
import tarfile
import time

import pytest

from incman.workspace.portable import backup, restore
from incman.workspace.service import Workspace, WorkspaceError

WRITER = """
import sys
from incman.workspace.service import Workspace
ws = Workspace(sys.argv[1])
for i in range(int(sys.argv[3])):
    ws.add_note(sys.argv[2], f"race note {i}", actor="lead")
"""


def test_backup_during_writes_from_another_process_restores_and_verifies(tmp_path):
    ws, _ = Workspace.init(tmp_path / "ws", name="b", lead_id="lead", lead_name="L")
    cid = ws.open_case(title="busy", actor="lead")
    proc = subprocess.Popen([sys.executable, "-c", WRITER, str(ws.root), cid, "400"])
    archives = []
    try:
        for k in range(6):
            time.sleep(0.15)
            archives.append(tmp_path / f"b{k}.tgz")
            backup(ws, archives[-1], include_keys=True)
    finally:
        proc.wait(timeout=120)
    assert proc.returncode == 0
    for k, a in enumerate(archives):
        restore(a, tmp_path / f"r{k}")
        with Workspace(tmp_path / f"r{k}") as r:
            results = r.verify_all()
            assert all(rep.ok for _, rep, _ in results), [(c, rep.findings) for c, rep, _ in results if not rep.ok]
    ws.close()


def test_restore_failure_leaves_no_half_restored_directory(tmp_path):
    ws, _ = Workspace.init(tmp_path / "ws", name="b", lead_id="lead", lead_name="L")
    ws.open_case(title="x", actor="lead")
    backup(ws, tmp_path / "ok.tgz")
    # rebuild the archive with one member changed after the manifest was written
    bad = tmp_path / "bad.tgz"
    with tarfile.open(tmp_path / "ok.tgz") as src, tarfile.open(bad, "w:gz") as dst:
        for m in src.getmembers():
            data = src.extractfile(m).read()
            if m.name == "incman-workspace.json":
                data = data.replace(b'"name": "b"', b'"name": "c"')
                m.size = len(data)
            dst.addfile(m, io.BytesIO(data))
    with pytest.raises(WorkspaceError, match="does not match"):
        restore(bad, tmp_path / "r")
    assert not (tmp_path / "r").exists()
    ws.close()
