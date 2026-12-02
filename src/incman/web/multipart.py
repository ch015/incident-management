"""Streaming ``multipart/form-data`` parser (v0.3 review V3-m3).

Reads exactly ``length`` bytes from ``stream`` in chunks and writes file
parts straight to files in ``tmpdir``, so an upload never sits in memory:
the buffer holds at most one chunk plus the boundary. Ordinary fields are
kept in memory up to ``field_limit`` bytes each. Uploaded files get fixed
names (``upload-1``, ...); the name the browser sent is only returned as a
cleaned string, never used as a path (review V3-m4).
"""

from __future__ import annotations

import re
from email.parser import HeaderParser
from pathlib import Path
from typing import BinaryIO

_BOUNDARY = re.compile(r'boundary="?([^";]{1,70})"?')


class MultipartError(ValueError):
    pass


def boundary_of(content_type: str) -> str:
    m = _BOUNDARY.search(content_type)
    if not m:
        raise MultipartError("multipart body without a boundary")
    return m.group(1)


def clean_filename(name: str | None) -> str:
    """Last path component without control characters; ``upload`` when nothing usable is left."""
    base = re.split(r"[\\/]", name or "")[-1]
    base = "".join(ch for ch in base if ch >= " " and ch != "\x7f").strip()
    return "upload" if base in ("", ".", "..") else base[:200]


def parse_multipart(
    stream: BinaryIO, length: int, boundary: str, tmpdir: str | Path, *, chunk: int = 1 << 16, field_limit: int = 1 << 20
) -> tuple[dict[str, str], dict[str, tuple[str, Path]]]:
    """Return ``(fields, files)`` with ``files[name] = (clean file name, path on disk)``."""
    tmpdir = Path(tmpdir)
    remaining = length
    buf = b""

    def fill() -> bool:
        nonlocal buf, remaining
        if remaining <= 0:
            return False
        data = stream.read(min(chunk, remaining))
        if not data:
            raise MultipartError("request body ended early")
        remaining -= len(data)
        buf += data
        return True

    first = b"--" + boundary.encode("latin-1")
    delim = b"\r\n" + first
    while len(buf) < len(first) + 2 and fill():
        pass
    if not buf.startswith(first):
        raise MultipartError("body does not start with the boundary")
    buf = buf[len(first):]
    fields: dict[str, str] = {}
    files: dict[str, tuple[str, Path]] = {}
    count = 0
    while True:
        while len(buf) < 2 and fill():
            pass
        if buf.startswith(b"--"):
            return fields, files  # closing boundary
        if not buf.startswith(b"\r\n"):
            raise MultipartError("malformed boundary line")
        buf = buf[2:]
        while b"\r\n\r\n" not in buf:
            if len(buf) > 16384:
                raise MultipartError("part headers too long")
            if not fill():
                raise MultipartError("part headers not terminated")
        raw_headers, buf = buf.split(b"\r\n\r\n", 1)
        headers = HeaderParser().parsestr(raw_headers.decode("utf-8", "replace"))
        disposition = headers.get("Content-Disposition", "")
        name = _param(disposition, "name")
        filename = _param(disposition, "filename")
        count += 1
        if filename is not None:
            target = tmpdir / f"upload-{count}"
            out = target.open("wb")
            size_cap = None
        else:
            target, out, size_cap = None, None, field_limit
        value = bytearray()
        try:
            while True:
                idx = buf.find(delim)
                if idx >= 0:
                    data, buf = buf[:idx], buf[idx + len(delim):]
                    _emit(out, value, data, size_cap)
                    break
                keep = len(delim) - 1  # a boundary may straddle two chunks
                if len(buf) > keep:
                    _emit(out, value, buf[:-keep], size_cap)
                    buf = buf[-keep:]
                if not fill():
                    raise MultipartError("part not terminated by the boundary")
        finally:
            if out is not None:
                out.close()
        if name:
            if target is not None:
                files[name] = (clean_filename(filename), target)
            else:
                fields[name] = value.decode("utf-8", "replace")


def _emit(out, value: bytearray, data: bytes, cap: int | None) -> None:
    if out is not None:
        out.write(data)
        return
    value.extend(data)
    if cap is not None and len(value) > cap:
        raise MultipartError(f"form field larger than {cap} bytes")


def _param(header: str, key: str) -> str | None:
    m = re.search(rf'(?:^|;)\s*{key}="((?:[^"\\]|\\.)*)"', header) or re.search(rf"(?:^|;)\s*{key}=([^;\s]*)", header)
    return None if m is None else m.group(1).replace('\\"', '"')
