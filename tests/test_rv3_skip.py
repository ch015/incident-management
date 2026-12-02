"""Review v0.3: V3-m11 (the requester can withdraw a skip request)."""

from __future__ import annotations

import pytest

from incman.case.engine import CaseError
from incman.workspace.service import Workspace

def test_requester_can_withdraw_a_skip_request(tmp_path):
    ws, _ = Workspace.init(tmp_path / "ws", name="b", lead_id="alice", lead_name="A")
    cid = ws.open_case(title="x", actor="alice", playbook="generic-incident")
    ws.request_skip(cid, "scope", actor="alice", reason="self")
    with pytest.raises(CaseError):
        ws.approve_skip(cid, "scope", actor="alice")
    ws.add_user("bob", name="B", role="responder", actor="alice")
    with pytest.raises(CaseError, match="only the requester"):
        ws.withdraw_skip(cid, "scope", actor="bob")
    ws.withdraw_skip(cid, "scope", actor="alice")
    assert ws.view_state(cid).skip_requests == {}
    ws.request_skip(cid, "scope", actor="bob", reason="again")  # a new request is possible
    ws.approve_skip(cid, "scope", actor="alice")
    assert ws.verify_case(cid)[0].ok
    ws.close()
