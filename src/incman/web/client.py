"""Minimal HTTP client for the web UI (v0.3).

Used by the tests and by ``scripts/realuse/http_e2e.py`` to drive a running
server exactly as a browser would: log in, keep the session cookie, read the
CSRF token from each page and post forms (including multipart uploads).
"""

from __future__ import annotations

import http.cookiejar
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass

_CSRF = re.compile(r'name="csrf" value="([^"]+)"')


@dataclass
class Response:
    status: int
    url: str
    body: bytes
    headers: dict[str, str]
    seconds: float

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        return None


class WebClient:
    def __init__(self, base: str, *, follow: bool = True) -> None:
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        handlers: list = [urllib.request.HTTPCookieProcessor(self.jar)]
        if not follow:
            handlers.append(_NoRedirect())
        self.opener = urllib.request.build_opener(*handlers)
        self.csrf = ""

    def _do(self, req: urllib.request.Request) -> Response:
        t0 = time.perf_counter()
        try:
            with self.opener.open(req, timeout=60) as r:
                body = r.read()
                resp = Response(r.status, r.geturl(), body, dict(r.headers), time.perf_counter() - t0)
        except urllib.error.HTTPError as e:
            resp = Response(e.code, req.full_url, e.read(), dict(e.headers), time.perf_counter() - t0)
        m = _CSRF.search(resp.text) if resp.headers.get("Content-Type", "").startswith("text/html") else None
        if m:
            self.csrf = m.group(1)
        return resp

    def get(self, path: str) -> Response:
        return self._do(urllib.request.Request(self.base + path, method="GET"))

    def post(self, path: str, fields: dict[str, str], *, csrf: bool = True, headers: dict[str, str] | None = None) -> Response:
        data = dict(fields)
        if csrf:
            data.setdefault("csrf", self.csrf)
        body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(self.base + path, data=body, method="POST",
                                     headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": self.base, **(headers or {})})
        return self._do(req)

    def post_file(self, path: str, fields: dict[str, str], file_field: str, filename: str, content: bytes) -> Response:
        boundary = "----incman" + secrets.token_hex(12)
        data = dict(fields)
        data.setdefault("csrf", self.csrf)
        chunks = []
        for k, v in data.items():
            chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
        chunks.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; filename=\"{filename}\"\r\n"
                      "Content-Type: application/octet-stream\r\n\r\n".encode() + content + b"\r\n")
        chunks.append(f"--{boundary}--\r\n".encode())
        req = urllib.request.Request(self.base + path, data=b"".join(chunks), method="POST",
                                     headers={"Content-Type": f"multipart/form-data; boundary={boundary}", "Origin": self.base})
        return self._do(req)

    def login(self, user: str, token: str) -> Response:
        self.get("/login")
        return self.post("/login", {"user": user, "token": token}, csrf=False)
