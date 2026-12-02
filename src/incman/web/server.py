"""Local web UI (v0.3, DESIGN.md §8.6). Standard library HTTP server.

Security model (see SECURITY.md):

* Binds to loopback only (127.0.0.1, ::1, localhost); any other address is
  refused. For remote use, tunnel (``ssh -L``) rather than exposing it.
* ``Host`` must name the loopback address and port the server listens on
  (blocks DNS rebinding).
* Login with a user id and that user's token (only its SHA-256 is stored).
  Session id: 256 random bits in an ``HttpOnly; SameSite=Strict`` cookie,
  renewed at login, expired after 8 idle hours or at logout.
* Every POST needs the session's CSRF token in the form, and an ``Origin``
  (when the browser sends one) equal to the server's own origin.
* Wrong tokens are throttled per user id (after 5 in 5 minutes: 429), but the
  right token always logs in, so wrong guesses cannot lock a user out.
* Responses carry a strict CSP (no inline script), ``X-Frame-Options: DENY``,
  ``nosniff``, ``no-referrer`` and ``no-store``. Evidence downloads are
  ``application/octet-stream`` attachments.
* Roles are checked by the workspace service on every action.

Plain HTTP on loopback: anyone with a shell as another local user may be able
to sniff loopback traffic on some systems; use it on a single-user machine.
"""

from __future__ import annotations

import json
import re
import secrets
import shutil
import socket
import sys
import tempfile
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from .. import __version__
from ..case.engine import CaseError
from ..workspace.config import ConfigError, read_config
from ..workspace.service import GateRefused, PermissionDenied, Workspace, WorkspaceError, parse_fact_value
from . import pages
from .multipart import MultipartError, boundary_of, parse_multipart

LOOPBACK = ("127.0.0.1", "::1", "localhost")
SESSION_IDLE_S = 8 * 3600
FORM_LIMIT = 1 << 20
LOGIN_WINDOW_S, LOGIN_MAX_FAIL = 300, 5
LOGIN_TRACKED_MAX = 1024  # user ids with recent failures kept in memory
COOKIE = "incman_session"
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


class Session:
    def __init__(self, user: str) -> None:
        self.user = user
        self.csrf = secrets.token_urlsafe(32)
        self.last = time.monotonic()
        self.flash: list[tuple[str, str]] = []


class App(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, root: Path, host: str, port: int, *, quiet: bool = False) -> None:
        self.quiet = quiet
        if host not in LOOPBACK:
            raise WorkspaceError(f"refusing to listen on {host}: the web UI binds to loopback only ({', '.join(LOOPBACK)})")
        self.ws = Workspace(root, shared=True)
        self.sessions: dict[str, Session] = {}
        self.login_failures: dict[str, list[float]] = {}
        self.lock = threading.Lock()
        self._config_mtime = (root / "incman-workspace.json").stat().st_mtime_ns
        self.address_family = socket.AF_INET6 if host == "::1" else socket.AF_INET
        super().__init__(("::1" if host == "::1" else "127.0.0.1", port), Handler)
        real_port = self.server_address[1]
        self.allowed_hosts = {f"127.0.0.1:{real_port}", f"localhost:{real_port}", f"[::1]:{real_port}"}
        self.allowed_origins = {f"http://{h}" for h in self.allowed_hosts}

    def refresh_config(self) -> None:
        path = self.ws.root / "incman-workspace.json"
        mtime = path.stat().st_mtime_ns
        if mtime != self._config_mtime:
            try:
                self.ws.config = read_config(self.ws.root)
                self._config_mtime = mtime
            except ConfigError:
                pass


class Handler(BaseHTTPRequestHandler):
    server: App
    server_version = f"incman/{__version__}"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:  # one line per request on stderr, no query strings
        if self.server.quiet:
            return
        sys.stderr.write(f"{self.log_date_time_string()} {self.command} {urlsplit(self.path).path} {args[1] if len(args) > 1 else ''}\n")

    # -- plumbing -------------------------------------------------------------------------
    def _send(self, status: int, body: bytes, ctype: str = "text/html; charset=utf-8", headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in {**SECURITY_HEADERS, "Content-Type": ctype, "Content-Length": str(len(body)), **(headers or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_file(self, path: Path, ctype: str, headers: dict[str, str]) -> None:
        """Stream a file in chunks; HEAD sends the headers only (review V3-m3)."""
        size = path.stat().st_size
        self.send_response(200)
        for k, v in {**SECURITY_HEADERS, "Content-Type": ctype, "Content-Length": str(size), **headers}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            with path.open("rb") as fh:
                shutil.copyfileobj(fh, self.wfile, 1 << 16)

    def _html(self, text: str, status: int = 200, headers: dict[str, str] | None = None) -> None:
        self._send(status, text.encode("utf-8"), headers=headers)

    def _redirect(self, where: str, headers: dict[str, str] | None = None) -> None:
        self._send(HTTPStatus.SEE_OTHER, b"", headers={"Location": where, **(headers or {})})

    def _error(self, status: int, msg: str) -> None:
        self._html(pages.layout("Error", f"<h1>{status}</h1><p>{pages.esc(msg)}</p><p><a href=\"/\">Back</a></p>"), status)

    def _host_ok(self) -> bool:
        if self.headers.get("Host") not in self.server.allowed_hosts:
            self._send(HTTPStatus.MISDIRECTED_REQUEST, b"wrong Host header\n", "text/plain")
            return False
        return True

    def _session(self, *, touch: bool = True) -> tuple[str, Session] | None:
        """The caller's session. ``touch=False`` (background polling) does not count as
        activity, so an open tab does not keep a session alive past the idle limit (V3-m12)."""
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        try:
            cookie = SimpleCookie(raw)
        except Exception:  # noqa: BLE001 - malformed cookie header means no session
            return None
        if COOKIE not in cookie:
            return None
        sid = cookie[COOKIE].value
        with self.server.lock:
            sess = self.server.sessions.get(sid)
            if sess is None:
                return None
            if time.monotonic() - sess.last > SESSION_IDLE_S:
                del self.server.sessions[sid]
                return None
            self.server.refresh_config()
            try:
                user = self.server.ws.config.user(sess.user)
            except ConfigError:
                user = None
            if user is None or user.disabled:
                del self.server.sessions[sid]
                return None
            if touch:
                sess.last = time.monotonic()
            return sid, sess

    def _role(self, sess: Session) -> str:
        return self.server.ws.config.user(sess.user).role

    def _content_length(self, limit: int) -> int:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise WorkspaceError("Content-Length required") from None
        if length < 0 or length > limit:
            raise WorkspaceError(f"request body of {length} bytes is above the limit of {limit}")
        return length

    def _form(self, tmpdir: str | None = None) -> tuple[dict[str, str], dict[str, tuple[str, Path]]]:
        """Form fields, and uploaded files as ``name -> (clean file name, temporary path)``.

        Multipart bodies are streamed to files in ``tmpdir`` and never held in
        memory (review V3-m3); the browser's file name is cleaned and used only
        as a label (V3-m4).
        """
        ctype = self.headers.get("Content-Type", "")
        if ctype.startswith("multipart/form-data"):
            length = self._content_length(self.server.ws.config.max_upload_bytes + FORM_LIMIT)
            if tmpdir is None:
                raise WorkspaceError("uploads are not accepted here")
            try:
                return parse_multipart(self.rfile, length, boundary_of(ctype), tmpdir, field_limit=FORM_LIMIT)
            except MultipartError as exc:
                raise WorkspaceError(f"malformed upload: {exc}") from exc
        body = self.rfile.read(self._content_length(FORM_LIMIT))
        return {k: v[0] for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}, {}

    def _same_origin(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.server.allowed_origins:
            return False
        site = self.headers.get("Sec-Fetch-Site")
        return site in (None, "same-origin", "none")

    # -- GET --------------------------------------------------------------------------------
    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._host_ok():
            return
        parts = urlsplit(self.path)
        path = parts.path
        if path.startswith("/static/"):
            name = path.removeprefix("/static/")
            if name not in ("app.css", "app.js"):
                return self._error(404, "not found")
            data = Path(str(files("incman") / "web" / "static" / name)).read_bytes()
            return self._send(200, data, "text/css; charset=utf-8" if name.endswith(".css") else "text/javascript; charset=utf-8")
        if path == "/login":
            return self._html(pages.login_page())
        found = self._session(touch=not path.endswith("/head"))
        if found is None:
            return self._redirect("/login")
        _, sess = found
        role = self._role(sess)
        flash, sess.flash = sess.flash, []
        ws = self.server.ws
        try:
            if path == "/":
                q = parse_qs(parts.query)
                status = q.get("status", ["open"])[0]
                query = q.get("q", [""])[0][:200]
                rows = ws.list_cases(status=status if status in ("open", "closed", "all") else "open", query=query)
                counts = ws.count_cases()
                playbooks = {pid: pb_name for pid, pb_name in self._playbook_names().items()}
                body = pages.cases_page(rows, counts, status, query, playbooks, sess.csrf, role in ("responder", "lead"))
                return self._html(pages.layout("Cases", body, user=sess.user, role=role, csrf=sess.csrf, flash=flash))
            segs = [unquote(s) for s in path.strip("/").split("/")]
            if len(segs) >= 2 and segs[0] == "cases":
                cid = segs[1]
                if len(segs) == 2:
                    v = ws.view(cid)
                    users = [x.id for x in ws.config.users if not x.disabled and x.role != "viewer"]
                    body = pages.case_page(v, user=sess.user, role=role, csrf=sess.csrf, users=users)
                    return self._html(pages.layout(cid, body, user=sess.user, role=role, csrf=sess.csrf, flash=flash,
                                                   head_url=f"/cases/{pages.u(cid)}/head", seq=v.state.last_seq))
                tail = segs[2]
                if tail == "head" and len(segs) == 3:
                    st = ws.view_state(cid)
                    return self._send(200, json.dumps({"seq": st.last_seq}).encode(), "application/json")
                if tail == "verify":
                    report, note = ws.verify_case(cid)
                    v = ws.view(cid)
                    users = [x.id for x in ws.config.users if not x.disabled and x.role != "viewer"]
                    verify = {"ok": report.ok, "records": report.records, "anchors_checked": report.anchors_checked,
                              "anchors_matched": report.anchors_matched, "hmac": report.macs_checked, "replay": note,
                              "findings": [f.__dict__ for f in report.findings]}
                    body = pages.case_page(v, user=sess.user, role=role, csrf=sess.csrf, users=users, verify=verify)
                    return self._html(pages.layout(cid, body, user=sess.user, role=role, csrf=sess.csrf, flash=flash,
                                                   head_url=f"/cases/{pages.u(cid)}/head", seq=v.state.last_seq))
                if tail == "timeline":
                    return self._html(pages.layout(f"{cid} timeline", pages.timeline_page(ws.view(cid)), user=sess.user, role=role, csrf=sess.csrf))
                if tail.startswith("report."):
                    from ..report import build_report, to_html, to_json, to_markdown

                    fmt = tail.removeprefix("report.")
                    render = {"html": (to_html, "text/html; charset=utf-8"), "md": (to_markdown, "text/markdown; charset=utf-8"),
                              "json": (to_json, "application/json")}.get(fmt)
                    if render is None:
                        return self._error(404, "unknown report format")
                    text = render[0](build_report(ws, cid))
                    disp = {} if fmt == "html" else {"Content-Disposition": f"attachment; filename=\"{cid}-report.{fmt}\""}
                    return self._send(200, text.encode("utf-8"), render[1], headers=disp)
                if tail == "evidence" and len(segs) == 4:
                    p, item = ws.evidence_path(cid, segs[3])
                    if not p.is_file():
                        return self._error(404, "evidence bytes are missing from the store")
                    return self._send_file(p, "application/octet-stream",
                                           {"Content-Disposition": f"attachment; filename=\"{pages.u(segs[3])}-{item['sha256'][:12]}.bin\""})
            return self._error(404, "not found")
        except WorkspaceError as exc:
            return self._error(404, str(exc))

    def _playbook_names(self) -> dict[str, str]:
        return {pid: pb.name for pid, (_, pb) in self.server.ws.playbooks().items()}

    # -- POST -------------------------------------------------------------------------------
    def do_POST(self) -> None:
        if not self._host_ok():
            return
        if not self._same_origin():
            return self._error(403, "cross-origin request refused")
        path = urlsplit(self.path).path
        if path == "/login":
            return self._login()
        found = self._session()
        if found is None:
            return self._error(403, "not logged in")
        sid, sess = found
        with tempfile.TemporaryDirectory(prefix="incman-upload-") as tmp:
            self._post(path, sid, sess, tmp)

    def _post(self, path: str, sid: str, sess: Session, tmp: str) -> None:
        try:
            fields, uploads = self._form(tmp)
        except WorkspaceError as exc:
            self.close_connection = True  # the unread body is still on the socket
            return self._send(413, pages.layout("Too large", f"<h1>413</h1><p>{pages.esc(exc)}</p>").encode(), headers={"Connection": "close"})
        if not secrets.compare_digest(fields.get("csrf", ""), sess.csrf):
            return self._error(403, "missing or wrong CSRF token; reload the page")
        if path == "/logout":
            with self.server.lock:
                self.server.sessions.pop(sid, None)
            return self._redirect("/login", {"Set-Cookie": f"{COOKIE}=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict"})
        ws, user = self.server.ws, sess.user
        back = "/"
        try:
            if path == "/cases":
                cid = ws.open_case(title=fields.get("title", ""), actor=user, playbook=fields.get("playbook") or None,
                                   severity=fields.get("severity") or None, gate=fields.get("gate") or None,
                                   description=fields.get("description", ""))
                sess.flash.append(("ok", f"opened {cid}"))
                return self._redirect(f"/cases/{pages.u(cid)}")
            if path == "/import":
                name, upload = uploads.get("file", ("", None))
                if upload is None or upload.stat().st_size == 0:
                    raise WorkspaceError("choose a file to import")
                named = upload.with_name(f"named-{upload.name}")
                named.mkdir()
                target = named / name  # keeps the original name for the evidence record
                upload.rename(target)
                r = ws.import_alerts(target, actor=user, group_by=fields.get("group_by", "none"), playbook=fields.get("playbook") or None,
                                     min_level=fields.get("min_level") or None)
                sess.flash.append(("ok" if not r.errors else "error",
                                   f"{r.records} records: {r.imported} imported into {len(r.cases)} case(s), "
                                   f"{r.already_imported} imported before, {r.duplicates_in_file} repeated in the file, {len(r.errors)} rejected"
                                   + (f" (first: line {r.errors[0][0]}: {r.errors[0][1]})" if r.errors else "")))
                if len(r.cases) == 1:
                    return self._redirect(f"/cases/{pages.u(next(iter(r.cases)))}")
                return self._redirect("/")
            segs = [unquote(s) for s in path.strip("/").split("/")]
            if len(segs) == 3 and segs[0] == "cases" and segs[2] == "action":
                cid = segs[1]
                back = f"/cases/{pages.u(cid)}"
                self._action(ws, cid, user, fields, uploads, sess)
                return self._redirect(back)
            return self._error(404, "not found")
        except GateRefused as exc:
            sess.flash.append(("error", f"{exc}"))
        except (PermissionDenied, CaseError, WorkspaceError, ValueError) as exc:
            sess.flash.append(("error", str(exc)))
        return self._redirect(back)

    def _action(self, ws: Workspace, cid: str, user: str, f: dict[str, str], uploads: dict[str, tuple[str, Path]], sess: Session) -> None:
        op = f.get("op", "")
        step = f.get("step", "")
        if op == "step_done":
            ws.complete_step(cid, step, actor=user, note=f.get("note") or None)
            sess.flash.append(("ok", f"{step} done"))
        elif op == "step_assign":
            ws.assign_step(cid, step, f.get("assignee", ""), actor=user)
        elif op == "skip_request":
            ws.request_skip(cid, step, actor=user, reason=f.get("reason", ""))
            sess.flash.append(("ok", f"skip of {step} requested; a lead other than you must approve"))
        elif op == "skip_approve":
            ws.approve_skip(cid, step, actor=user)
        elif op == "skip_withdraw":
            ws.withdraw_skip(cid, step, actor=user)
        elif op == "skip_reject":
            ws.reject_skip(cid, step, actor=user, reason=f.get("reason", ""))
        elif op == "phase":
            ws.move_phase(cid, f.get("target", ""), actor=user, confirm=f.get("confirm") == "1")
            sess.flash.append(("ok", f"now in {f.get('target')}"))
        elif op == "close":
            ws.close_case(cid, actor=user, summary=f.get("summary", ""), confirm=f.get("confirm") == "1")
            sess.flash.append(("ok", "case closed"))
        elif op == "note":
            at = f.get("at") or None
            when = None
            if at:
                from ..alerts.parse import parse_time

                # datetime-local sends no zone: read it as UTC; typed offsets (+09:00, Z) are kept (N5)
                has_zone = at.endswith(("Z", "z")) or bool(re.search(r"[+-]\d{2}:?\d{2}$", at))
                when, _ = parse_time(at if has_zone else at + "Z")
            ws.add_note(cid, f.get("text", ""), actor=user, event_time=when)
        elif op == "observable":
            ws.add_observable(cid, f.get("kind", ""), f.get("value", ""), actor=user)
        elif op == "fact":
            ws.set_fact(cid, f.get("name", "").strip(), parse_fact_value(f.get("value", "")), actor=user)
        elif op == "assign":
            ws.assign_case(cid, f.get("assignee", ""), actor=user)
        elif op == "evidence_add":
            name, upload = uploads.get("file", ("", None))
            if upload is None:
                raise WorkspaceError("choose a file")
            ev = ws.add_evidence(cid, upload, actor=user, description=f.get("description", ""), filename=name)
            sess.flash.append(("ok", f"evidence {ev.payload['evidence_id']} sha256 {ev.payload['sha256']}"))
        elif op == "evidence_transfer":
            ws.transfer_evidence(cid, f.get("evidence_id", ""), to=f.get("to", ""), actor=user, reason=f.get("reason", ""))
        else:
            raise WorkspaceError(f"unknown action {op!r}")

    def _login(self) -> None:
        try:
            fields, _ = self._form()
        except WorkspaceError as exc:
            return self._error(413, str(exc))
        user_id, token = fields.get("user", "").strip()[:64], fields.get("token", "").strip()
        now = time.monotonic()
        with self.server.lock:
            self.server.refresh_config()
            try:
                ok = self.server.ws.config.user(user_id).check_token(token)
            except ConfigError:
                ok = False
            failures = self.server.login_failures
            fails = [t for t in failures.get(user_id, []) if now - t < LOGIN_WINDOW_S]
            if not ok:
                # Wrong tokens are throttled per user id, but the right token always works:
                # someone who guesses wrong cannot lock the real user out (review V3-m6).
                # Tokens have 256 random bits, so the throttle only slows noise down.
                fails.append(now)
                failures[user_id] = fails
                if len(failures) > LOGIN_TRACKED_MAX:
                    for key in [k for k, v in failures.items() if not v or now - v[-1] >= LOGIN_WINDOW_S]:
                        del failures[key]
                    while len(failures) > LOGIN_TRACKED_MAX:
                        failures.pop(next(iter(failures)))
                if len(fails) > LOGIN_MAX_FAIL:
                    return self._html(pages.login_page("too many failed attempts; wait a few minutes"), 429)
                return self._html(pages.login_page("unknown user or wrong token"), 403)
            failures.pop(user_id, None)
            sid = secrets.token_urlsafe(32)
            self.server.sessions[sid] = Session(user_id)
        self._redirect("/", {"Set-Cookie": f"{COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict"})


def make_server(root: Path, host: str = "127.0.0.1", port: int = 8765, *, quiet: bool = False) -> App:
    return App(Path(root), host, port, quiet=quiet)


def serve(root: Path, host: str = "127.0.0.1", port: int = 8765) -> int:
    app = make_server(root, host, port)
    shown = "[::1]" if host == "::1" else "127.0.0.1"
    print(f"incman {__version__} web UI for {app.ws.root} on http://{shown}:{app.server_address[1]}/ (Ctrl-C to stop)", flush=True)
    try:
        app.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.server_close()
        app.ws.close()
    return 0
