"""Playbook LOCK files (DESIGN.md §5.4 step 1).

A family's experiment playbooks are written before its ground truth. The
LOCK file in ``specs/playbooks/<family>/`` records the SHA-256 of every file
in that directory (except LOCK itself) and a digest over them. Ground-truth
files carry that digest in ``playbook_lock``; ``check_lock`` confirms the
playbooks are unchanged, and ``lock_order`` uses git, when available, to
confirm the truth was committed after the LOCK.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import yaml

from ..core.canon import canonical_bytes, sha256_hex

FORMAT = "incman-playbook-lock/v0"


class LockError(ValueError):
    pass


def file_hashes(directory: Path) -> dict[str, str]:
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(directory.iterdir())
        if p.is_file() and p.name != "LOCK"
    }


def digest(files: dict[str, str]) -> str:
    return sha256_hex(canonical_bytes(files))


def write_lock(directory: Path) -> str:
    files = file_hashes(directory)
    d = digest(files)
    body = {"format": FORMAT, "files": files, "digest": d}
    (directory / "LOCK").write_text(yaml.safe_dump(body, sort_keys=True), encoding="utf-8")
    return d


def check_lock(directory: Path) -> str:
    """Return the digest if LOCK matches the files; raise LockError otherwise."""
    lock = yaml.safe_load((directory / "LOCK").read_text(encoding="utf-8"))
    if lock.get("format") != FORMAT:
        raise LockError(f"{directory}/LOCK: unknown format")
    files = file_hashes(directory)
    if files != lock["files"] or digest(files) != lock["digest"]:
        raise LockError(f"{directory}: playbook files differ from LOCK")
    return lock["digest"]


def _first_commit_time(path: Path) -> int | None:
    try:
        out = subprocess.run(
            ["git", "log", "--diff-filter=A", "--follow", "--format=%ct", "--", str(path.name)],
            cwd=path.parent,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    lines = out.stdout.split()
    return int(lines[-1]) if out.returncode == 0 and lines else None


def lock_order(lock_path: Path, truth_path: Path) -> str:
    """``ok`` if the truth file was first committed after the LOCK, ``violated`` if
    before, ``unknown`` without git history (e.g. an sdist)."""
    a, b = _first_commit_time(lock_path), _first_commit_time(truth_path)
    if a is None or b is None:
        return "unknown"
    return "ok" if b >= a else "violated"
