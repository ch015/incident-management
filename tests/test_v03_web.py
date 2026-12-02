"""v0.3 web UI over real HTTP on a loopback port: auth, CSRF, origin/host checks, roles, uploads."""

from __future__ import annotations

import re
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from incman.web.client import WebClient
from incman.web.server import make_server
from incman.workspace.service import Workspace, WorkspaceError

FIX = Path(__file__).parent / "fixtures" / "alerts"


def flashes(resp) -> list[str]:
    return re.findall(r'class="flash [a-z]+">([^<]*)', resp.text)


@pytest.fixture
def server(tmp_path):
    ws, lead_token = Workspace.init(tmp_path / "ws", name="web-test", lead_id="lead", lead_name="Lead")
    tokens = {"lead": lead_token,
              "resp": ws.add_user("resp", name="R", role="responder", actor="lead"),
              "view": ws.add_user("view", name="V", role="viewer", actor="lead")}
    ws.close()
    app = make_server(tmp_path / "ws", port=0)
    thread = threading.Thread(target=app.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{app.server_address[1]}"
    yield app, base, tokens
    app.shutdown()
    app.server_close()
    app.ws.close()


def test_refuses_non_loopback(tmp_path):
    Workspace.init(tmp_path / "w", name="x", lead_id="a", lead_name="a")[0].close()
    with pytest.raises(WorkspaceError, match="loopback"):
        make_server(tmp_path / "w", host="0.0.0.0", port=0)


def test_login_session_and_headers(server):
    app, base, tokens = server
    c = WebClient(base)
    r = c.get("/")
    assert r.url.endswith("/login")
    assert r.headers["X-Frame-Options"] == "DENY" and "script-src 'self'" in r.headers["Content-Security-Policy"]
    assert r.headers["Cache-Control"] == "no-store"
    raw = WebClient(base, follow=False)
    r = raw.post("/login", {"user": "lead", "token": tokens["lead"]}, csrf=False)
    assert r.status == 303
    cookie = r.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    assert c.login("lead", tokens["lead"]).url == base + "/"
    r = c.post("/logout", {})
    assert r.url.endswith("/login") and c.get("/").url.endswith("/login")


def test_login_rate_limit(server):
    _, base, tokens = server
    c = WebClient(base)
    for _ in range(5):
        assert c.post("/login", {"user": "resp", "token": "wrong"}, csrf=False).status == 403
    assert c.post("/login", {"user": "resp", "token": "wrong"}, csrf=False).status == 429
    # changed in the v0.3 review (V3-m6): the right token still works, so guesses cannot lock a user out
    assert c.post("/login", {"user": "resp", "token": tokens["resp"]}, csrf=False).url == base + "/"


def test_csrf_origin_and_host(server):
    _, base, tokens = server
    c = WebClient(base)
    c.login("resp", tokens["resp"])
    assert c.post("/cases", {"title": "x", "csrf": "forged"}).status == 403
    assert c.post("/cases", {"title": "x"}, headers={"Origin": "http://attacker.example"}).status == 403
    assert c.post("/cases", {"title": "x"}, headers={"Sec-Fetch-Site": "cross-site"}).status == 403
    req = urllib.request.Request(base + "/login", headers={"Host": "attacker.example"})
    with pytest.raises(urllib.error.HTTPError) as info:
        urllib.request.urlopen(req)
    assert info.value.code == 421
    r = c.post("/cases", {"title": "real", "severity": "low"})
    assert r.url.endswith("-0001") and flashes(r) == [f"opened {r.url.rsplit('/', 1)[1]}"]


def test_full_case_over_http_two_users(server):
    app, base, tokens = server
    lead, resp, view = WebClient(base), WebClient(base), WebClient(base)
    lead.login("lead", tokens["lead"])
    resp.login("resp", tokens["resp"])
    view.login("view", tokens["view"])
    r = resp.post_file("/import", {"group_by": "none", "playbook": "generic-incident", "min_level": ""}, "file", "alerts.jsonl",
                       (FIX / "hayabusa-synthetic.jsonl").read_bytes())
    cid = r.url.rsplit("/", 1)[1]
    assert flashes(r)[0].startswith("3 records: 3 imported into 1 case(s)")
    act = f"/cases/{cid}/action"
    resp.post(act, {"op": "step_done", "step": "validate", "note": ""})
    resp.post(act, {"op": "phase", "target": "triage"})
    assert "needs confirmation" in flashes(resp.post(act, {"op": "phase", "target": "containment"}))[0]
    resp.post(act, {"op": "skip_request", "step": "scope", "reason": "known"})
    assert "needs lead" in flashes(resp.post(act, {"op": "skip_approve", "step": "scope"}))[0]
    lead.get(f"/cases/{cid}")
    lead.post(act, {"op": "skip_approve", "step": "scope"})
    resp.post(act, {"op": "phase", "target": "containment", "confirm": "1"})
    r = resp.post_file(act, {"op": "evidence_add", "description": "disk image"}, "file", "disk.img", b"\x00" * 4096)
    assert flashes(r)[0].startswith("evidence E002 sha256 ")
    resp.post(act, {"op": "note", "text": "isolated host", "at": "2026-03-02T09:00:00"})
    resp.post(act, {"op": "fact", "name": "severity", "value": "high"})
    # viewer can read but not write
    assert view.get(f"/cases/{cid}").status == 200
    assert "needs responder" in flashes(view.post(act, {"op": "note", "text": "x"}))[0]
    # reports and evidence download
    assert lead.get(f"/cases/{cid}/report.json").headers["Content-Type"] == "application/json"
    dl = lead.get(f"/cases/{cid}/evidence/E002")
    assert dl.body == b"\x00" * 4096 and dl.headers["Content-Type"] == "application/octet-stream"
    assert "Verification OK" in lead.get(f"/cases/{cid}/verify").text
    head = int(re.search(r'"seq": (\d+)', lead.get(f"/cases/{cid}/head").text).group(1))
    assert head == app.ws.view_state(cid).last_seq
    # the page shows timeline entries written with an earlier event time
    assert "isolated host" in lead.get(f"/cases/{cid}/timeline").text


def test_escapes_hostile_titles(server):
    _, base, tokens = server
    c = WebClient(base)
    c.login("lead", tokens["lead"])
    r = c.post("/cases", {"title": "<img src=x onerror=alert(1)>"})
    assert "<img src=x" not in r.text and "&lt;img src=x onerror=alert(1)&gt;" in r.text
    assert "<img src=x" not in c.get("/").text


def test_upload_limit(server):
    app, base, tokens = server
    app.ws.config.max_upload_bytes = 1000
    c = WebClient(base)
    c.login("lead", tokens["lead"])
    # above the limit plus the 1 MiB form allowance: 413 and the connection is closed, so the
    # client may see the status or a broken pipe while still sending; either way nothing is imported
    try:
        r = c.post_file("/import", {"group_by": "none"}, "file", "big.json", b"[" + b" " * (1 << 21) + b"]")
        assert r.status == 413
    except urllib.error.URLError:
        pass
    assert app.ws.case_ids() == []


def test_disabled_user_loses_session(server):
    app, base, tokens = server
    c = WebClient(base)
    c.login("resp", tokens["resp"])
    assert c.get("/").url == base + "/"
    with Workspace(app.ws.root) as other:
        other.set_user("resp", actor="lead", disabled=True)
    assert c.get("/").url.endswith("/login")
