"""Review v0.3: V3-M1 (playbook path from the web), V3-m3 (streamed uploads and downloads),
V3-m4 (upload named ".."), V3-m6 (login lockout), V3-m12 (/head polling keeps sessions alive), N5 (note time zone)."""

from __future__ import annotations

import http.client
import re
import threading
import time
import tracemalloc
from pathlib import Path

import pytest

from incman.web.client import WebClient
from incman.web.server import make_server
from incman.workspace.service import Workspace, WorkspaceError

SECRET_YAML = 'db:\n  user: admin\n  password: "hunter2-SECRET-VALUE\n'


def flashes(resp) -> list[str]:
    return re.findall(r'class="flash [a-z]+">([^<]*)', resp.text)


@pytest.fixture
def server(tmp_path):
    ws, lead = Workspace.init(tmp_path / "ws", name="rv3", lead_id="lead", lead_name="Lead")
    tokens = {"lead": lead, "resp": ws.add_user("resp", name="R", role="responder", actor="lead")}
    ws.close()
    app = make_server(tmp_path / "ws", port=0, quiet=True)
    threading.Thread(target=app.serve_forever, daemon=True).start()
    yield app, f"http://127.0.0.1:{app.server_address[1]}", tokens
    app.shutdown()
    app.server_close()
    app.ws.close()


# -- V3-M1 ------------------------------------------------------------------------------------
def test_web_playbook_field_takes_ids_only(server, tmp_path):
    app, base, tokens = server
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "app-secrets.yaml").write_text(SECRET_YAML)
    good = outside / "valid.yaml"
    good.write_text((Path(__file__).parent.parent / "src/incman/playbooks/generic-incident.yaml").read_text())
    c = WebClient(base)
    c.login("resp", tokens["resp"])
    for ref in (str(outside / "app-secrets.yaml"), str(good), "../outside/valid.yaml", str(outside / "missing.yaml")):
        r = c.post("/cases", {"title": "p", "playbook": ref})
        text = " ".join(flashes(r))
        assert "hunter2" not in r.text and "password" not in r.text, ref
        assert str(outside) not in r.text, ref  # neither content nor the path is echoed
        assert "unknown playbook" in text, ref
    r = c.post_file("/import", {"group_by": "none", "playbook": str(good)}, "file", "a.jsonl",
                    b'{"title":"x","@timestamp":"2026-01-01T00:00:00Z"}\n')
    assert "unknown playbook" in " ".join(flashes(r))
    assert app.ws.case_ids() == []
    assert not list((app.ws.root / "playbooks" / ".used").iterdir())
    # ids still work
    r = c.post("/cases", {"title": "ok", "playbook": "generic-incident"})
    assert flashes(r)[0].startswith("opened ")


def test_service_refuses_paths_unless_allowed(tmp_path):
    ws, _ = Workspace.init(tmp_path / "w", name="x", lead_id="a", lead_name="a")
    pb = tmp_path / "custom.yaml"
    pb.write_text((Path(__file__).parent.parent / "src/incman/playbooks/generic-incident.yaml").read_text().replace("id: generic-incident", "id: custom-pb"))
    with pytest.raises(WorkspaceError, match="unknown playbook"):
        ws.open_case(title="x", actor="a", playbook=str(pb))
    cid = ws.open_case(title="x", actor="a", playbook=str(pb), allow_path=True)  # the CLI may name a file
    assert ws.view(cid).playbook.id == "custom-pb"
    ws.close()


# -- V3-m3 ------------------------------------------------------------------------------------
def _multipart_file(tmp_path: Path, csrf: str, size: int) -> tuple[Path, str]:
    """Write a multipart body to disk so the client side holds no copy of it."""
    boundary = "rv3boundary0123456789"
    body = tmp_path / "body.bin"
    with body.open("wb") as fh:
        for k, v in (("csrf", csrf), ("op", "evidence_add"), ("description", "big")):
            fh.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
        fh.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"big.bin\"\r\n\r\n".encode())
        block = b"\1" * (1 << 20)
        for _ in range(size // len(block)):
            fh.write(block)
        fh.write(f"\r\n--{boundary}--\r\n".encode())
    return body, boundary


def test_upload_and_download_are_streamed(server, tmp_path):
    app, base, tokens = server
    port = app.server_address[1]
    c = WebClient(base)
    c.login("resp", tokens["resp"])
    cid = c.post("/cases", {"title": "big"}).url.rsplit("/", 1)[1]
    cookie = next(iter(c.jar)).value
    hdr = {"Cookie": f"incman_session={cookie}", "Host": f"127.0.0.1:{port}", "Origin": base}
    size = 24 * 1024 * 1024
    body, boundary = _multipart_file(tmp_path, c.csrf, size)
    tracemalloc.start()
    conn = http.client.HTTPConnection("127.0.0.1", port)
    with body.open("rb") as fh:
        conn.request("POST", f"/cases/{cid}/action", body=fh,
                     headers={**hdr, "Content-Type": f"multipart/form-data; boundary={boundary}", "Content-Length": str(body.stat().st_size)})
        resp = conn.getresponse()
        resp.read()
    _, peak = tracemalloc.get_traced_memory()
    assert resp.status == 303
    assert app.ws.view_state(cid).evidence["E001"]["sha256"]
    assert peak < size / 4, f"upload peak {peak / 2**20:.1f} MiB for a {size / 2**20:.0f} MiB body"
    # download: read in chunks; the server must not load the file
    tracemalloc.reset_peak()
    conn.request("GET", f"/cases/{cid}/evidence/E001", headers=hdr)
    resp = conn.getresponse()
    got = 0
    while chunk := resp.read(1 << 16):
        got += len(chunk)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert got == size and peak < size / 4, f"download peak {peak / 2**20:.1f} MiB"
    conn.request("HEAD", f"/cases/{cid}/evidence/E001", headers=hdr)
    head = conn.getresponse()
    assert head.status == 200 and head.read() == b"" and int(head.getheader("Content-Length")) == size
    conn.close()


def test_multipart_parser_boundary_split_across_chunks(tmp_path):
    import io

    from incman.web.multipart import parse_multipart

    boundary = "XyZ123"
    data = b"line1\r\n--XyZ12 not a boundary\r\n" * 50
    body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"op\"\r\n\r\nevidence_add\r\n"
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n").encode()
    body += data + f"\r\n--{boundary}--\r\n".encode()
    for chunk in (1, 3, 7, 64, 1 << 16):
        fields, files = parse_multipart(io.BytesIO(body), len(body), boundary, tmp_path, chunk=chunk, field_limit=1000)
        assert fields == {"op": "evidence_add"}
        name, path = files["file"]
        assert name == "a.bin" and Path(path).read_bytes() == data, chunk


# -- V3-m4 ------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["..", ".", "", "../../x/..", "a\x00b"])
def test_upload_with_odd_file_name(server, name):
    app, base, tokens = server
    c = WebClient(base)
    c.login("resp", tokens["resp"])
    cid = c.post("/cases", {"title": "f"}).url.rsplit("/", 1)[1]
    r = c.post_file(f"/cases/{cid}/action", {"op": "evidence_add"}, "file", name, b"data")
    assert r.status == 200 and flashes(r)[0].startswith("evidence E001"), flashes(r)
    ev = app.ws.view(cid).events[-1]
    assert ev.payload["filename"] not in ("", ".", "..") and "/" not in ev.payload["filename"] and "\x00" not in ev.payload["filename"]


# -- V3-m6 ------------------------------------------------------------------------------------
def test_wrong_tokens_do_not_lock_out_the_real_user(server):
    app, base, tokens = server
    attacker = WebClient(base)
    statuses = [attacker.post("/login", {"user": "resp", "token": "wrong"}, csrf=False).status for _ in range(8)]
    assert statuses[:5] == [403] * 5 and set(statuses[5:]) == {429}
    real = WebClient(base)
    assert real.login("resp", tokens["resp"]).url == base + "/"
    for i in range(3000):  # failures for made-up ids must not grow memory without bound
        app.login_failures.setdefault(f"user{i}", []).append(time.monotonic())
    attacker.post("/login", {"user": "someone", "token": "x"}, csrf=False)
    assert len(app.login_failures) <= 1024


# -- V3-m12 -----------------------------------------------------------------------------------
def test_head_polling_does_not_extend_the_session(server):
    app, base, tokens = server
    c = WebClient(base)
    c.login("resp", tokens["resp"])
    cid = c.post("/cases", {"title": "h"}).url.rsplit("/", 1)[1]
    sess = next(iter(app.sessions.values()))
    sess.last -= 100
    before = sess.last
    assert c.get(f"/cases/{cid}/head").status == 200
    assert sess.last == before
    c.get(f"/cases/{cid}")
    assert sess.last > before


# -- N5 ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(("at", "iso"), [
    ("2026-03-02T18:00:00+09:00", "2026-03-02T09:00:00Z"),
    ("2026-03-02T09:00", "2026-03-02T09:00:00Z"),  # datetime-local without seconds, read as UTC
    ("2026-03-02T09:00:00Z", "2026-03-02T09:00:00Z"),
])
def test_web_note_time_zones(server, at, iso):
    from incman.timeline.projection import iso as to_iso

    app, base, tokens = server
    c = WebClient(base)
    c.login("resp", tokens["resp"])
    cid = c.post("/cases", {"title": "n"}).url.rsplit("/", 1)[1]
    r = c.post(f"/cases/{cid}/action", {"op": "note", "text": "t", "at": at})
    assert not [m for m in flashes(r) if "unrecognised" in m]
    ev = app.ws.view(cid).events[-1]
    assert ev.type == "note_added" and to_iso(ev.event_time) == iso
