"""Content-addressed evidence store (DESIGN.md §5.5, §8.3 ``evidence/``).

Evidence bytes live in a directory, one file per item, named by the SHA-256
of the bytes. The case log records ``evidence_registered`` with that hash, so
a later change to the bytes (K5) shows up as a mismatch between the file and
the logged hash. Tampering before registration (K6) cannot be seen: the log
then holds the hash of the forged bytes.

Synthetic evidence for experiments is a fixed header plus seeded pseudo-random
bytes (DESIGN.md §5.5), never real data.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path

from ..core.seeds import component_rng

_SHA = re.compile(r"^[0-9a-f]{64}$")
SYNTHETIC_HEADER = b"INCMAN-SYNTHETIC-EVIDENCE/v0\n"


class EvidenceError(ValueError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def synthetic_evidence(seed: int | str, evidence_id: str, size: int = 4096) -> bytes:
    rng = component_rng(seed, f"evidence/{evidence_id}")
    return SYNTHETIC_HEADER + evidence_id.encode("utf-8") + b"\n" + rng.randbytes(size)


@dataclass(frozen=True)
class StoredItem:
    sha256: str
    size: int


class EvidenceStore:
    """Files named ``<sha256>`` under one directory. Writes never overwrite."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def path(self, sha256: str) -> Path:
        if not _SHA.match(sha256):
            raise EvidenceError("evidence key must be 64 lowercase hex characters")
        return self.root / sha256

    def put(self, data: bytes) -> StoredItem:
        digest = sha256_bytes(data)
        target = self.path(digest)
        if not target.exists():
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(data)
            tmp.replace(target)
        return StoredItem(digest, len(data))

    def put_file(self, source: str | Path, chunk: int = 1 << 20) -> StoredItem:
        """Stream a file into the store without reading it into memory (v0.3)."""
        digest, size = hashlib.sha256(), 0
        tmp = self.root / f".incoming-{os.getpid()}-{secrets.token_hex(8)}"
        try:
            with Path(source).open("rb") as src, tmp.open("wb") as dst:
                while block := src.read(chunk):
                    digest.update(block)
                    size += len(block)
                    dst.write(block)
                dst.flush()
                os.fsync(dst.fileno())
            target = self.path(digest.hexdigest())
            if target.exists():
                tmp.unlink()
            else:
                tmp.replace(target)
                target.chmod(0o440)
        finally:
            if tmp.exists():
                tmp.unlink()
        return StoredItem(digest.hexdigest(), size)

    def verify_item(self, sha256: str, chunk: int = 1 << 20) -> bool:
        """Re-hash a stored item; False when missing or changed."""
        target = self.path(sha256)
        if not target.exists():
            return False
        digest = hashlib.sha256()
        with target.open("rb") as fh:
            while block := fh.read(chunk):
                digest.update(block)
        return digest.hexdigest() == sha256

    def get(self, sha256: str) -> bytes:
        target = self.path(sha256)
        if not target.exists():
            raise EvidenceError(f"no evidence {sha256}")
        return target.read_bytes()

    def exists(self, sha256: str) -> bool:
        return self.path(sha256).exists()
