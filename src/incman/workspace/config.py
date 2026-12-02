"""Workspace configuration and users (v0.3, DESIGN.md §8.6).

``incman-workspace.json`` at the workspace root::

    {"format": "incman-workspace/v1", "name": ..., "created_at": <ms>,
     "case_prefix": "IR", "default_gate": "soft",
     "anchor_path": "anchors/anchors.jsonl", "mac_key_path": "keys/mac.key",
     "max_upload_bytes": 268435456,
     "users": [{"id": "alice", "name": "Alice", "role": "lead",
                "token_sha256": "...", "disabled": false}]}

Only the SHA-256 of each user's web token is stored; the token itself is
shown once when the user is created or the token is rotated. Roles:
``viewer`` (read), ``responder`` (work cases), ``lead`` (also approve skips,
close cases). The CLI trusts ``--as``: whoever can write the workspace files
can do anything anyway, so CLI role checks prevent mistakes, not attacks.
The web UI checks tokens.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator

CONFIG_NAME = "incman-workspace.json"
FORMAT = "incman-workspace/v1"
ROLES = ("viewer", "responder", "lead")
_USER_ID = re.compile(r"^[a-z][a-z0-9._-]{0,31}$")
_PREFIX = re.compile(r"^[A-Z][A-Z0-9]{0,7}$")


class ConfigError(ValueError):
    pass


def role_at_least(role: str, needed: str) -> bool:
    return ROLES.index(role) >= ROLES.index(needed)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_token() -> str:
    return "incman_" + secrets.token_urlsafe(32)


@dataclass
class User:
    id: str
    name: str
    role: str
    token_sha256: str
    disabled: bool = False

    def check_token(self, token: str) -> bool:
        return not self.disabled and hmac.compare_digest(token_hash(token), self.token_sha256)


@dataclass
class WorkspaceConfig:
    name: str
    created_at: int
    case_prefix: str = "IR"
    default_gate: str = "soft"
    anchor_path: str = "anchors/anchors.jsonl"
    mac_key_path: str | None = "keys/mac.key"
    max_upload_bytes: int = 256 * 1024 * 1024
    users: list[User] = field(default_factory=list)
    format: str = FORMAT

    def user(self, user_id: str) -> User:
        for u in self.users:
            if u.id == user_id:
                return u
        raise ConfigError(f"unknown user {user_id!r} (see: incman user list)")

    def to_json(self) -> bytes:
        data = asdict(self)
        return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()

    @classmethod
    def from_json(cls, raw: bytes, where: str) -> "WorkspaceConfig":
        try:
            data: dict[str, Any] = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ConfigError(f"{where}: invalid JSON: {exc}") from exc
        if not isinstance(data, dict) or data.get("format") != FORMAT:
            raise ConfigError(f"{where}: not an incman workspace config (format must be {FORMAT})")
        try:
            users = [User(**u) for u in data.pop("users", [])]
            cfg = cls(**data, users=users)
        except TypeError as exc:
            raise ConfigError(f"{where}: {exc}") from exc
        cfg.validate(where)
        return cfg

    def validate(self, where: str = CONFIG_NAME) -> None:
        if self.default_gate not in ("none", "soft", "hard"):
            raise ConfigError(f"{where}: default_gate must be none, soft or hard")
        if not _PREFIX.match(self.case_prefix):
            raise ConfigError(f"{where}: case_prefix must be 1-8 upper-case letters or digits")
        seen = set()
        for u in self.users:
            if not _USER_ID.match(u.id):
                raise ConfigError(f"{where}: invalid user id {u.id!r}")
            if u.id in seen:
                raise ConfigError(f"{where}: duplicate user {u.id!r}")
            if u.role not in ROLES:
                raise ConfigError(f"{where}: user {u.id}: role must be one of {ROLES}")
            seen.add(u.id)


def validate_user_id(user_id: str) -> None:
    if not _USER_ID.match(user_id):
        raise ConfigError("user id must be 1-32 characters: lower-case letter first, then a-z 0-9 . _ -")


@contextmanager
def config_lock(root: Path) -> Iterator[None]:
    with (root / ".config.lock").open("a") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def write_config(root: Path, cfg: WorkspaceConfig) -> None:
    cfg.validate()
    tmp = root / f".{CONFIG_NAME}.tmp"
    tmp.write_bytes(cfg.to_json())
    os.chmod(tmp, 0o600)
    tmp.replace(root / CONFIG_NAME)


def read_config(root: Path) -> WorkspaceConfig:
    path = root / CONFIG_NAME
    if not path.is_file():
        raise ConfigError(f"{root} is not an incman workspace (no {CONFIG_NAME}; create one with: incman init {root})")
    return WorkspaceConfig.from_json(path.read_bytes(), str(path))


def find_root(start: str | Path | None) -> Path:
    """``start`` if given; else $INCMAN_WORKSPACE; else the nearest parent of cwd holding the config."""
    if start:
        return Path(start).resolve()
    env = os.environ.get("INCMAN_WORKSPACE")
    if env:
        return Path(env).resolve()
    here = Path.cwd().resolve()
    for candidate in (here, *here.parents):
        if (candidate / CONFIG_NAME).is_file():
            return candidate
    raise ConfigError("no workspace: pass --ws DIR, set INCMAN_WORKSPACE, or run inside a workspace (incman init DIR creates one)")
