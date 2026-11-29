"""Minimal tampering tool for checking the verifier (DESIGN.md §5.5).

This covers K1 (edit a record), K2 (delete a middle record) and K9 (truncate
the tail), each either without hash recomputation (attacker A0) or with the
chain recomputed from the tampered point (attacker A1). It never touches the
anchor file or the HMAC key, which matches A0/A1. The full injector for
K1–K9 × A0–A2 is v0.4 work.

It always writes to a copy and refuses to overwrite the source.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path

from .canon import canonical_bytes
from .event import genesis_hash, hash_body

MODES = ("edit", "delete", "truncate")


class TamperError(ValueError):
    pass


def tamper_copy(src: Path, dst: Path, *, case_id: str, seq: int, mode: str, recompute: bool) -> None:
    if mode not in MODES:
        raise TamperError(f"mode must be one of {MODES}")
    if dst.exists() or dst.resolve() == src.resolve():
        raise TamperError(f"refusing to overwrite {dst}")
    shutil.copyfile(src, dst)
    db = sqlite3.connect(dst, isolation_level=None)
    try:
        db.execute("DROP TRIGGER IF EXISTS events_no_update")
        db.execute("DROP TRIGGER IF EXISTS events_no_delete")
        rows = db.execute("SELECT seq, body, hash, mac FROM events WHERE case_id = ? ORDER BY seq", (case_id,)).fetchall()
        if not any(r[0] == seq for r in rows):
            raise TamperError(f"case {case_id!r} has no record {seq}")
        records = [{"seq": r[0], "body": json.loads(r[1]), "hash": r[2], "mac": r[3]} for r in rows]
        index = next(i for i, r in enumerate(records) if r["seq"] == seq)
        if mode == "edit":
            records[index]["body"]["payload"] = {**records[index]["body"]["payload"], "tampered": True}
            if not recompute:
                records[index]["body_text"] = canonical_bytes(records[index]["body"]).decode()
        elif mode == "delete":
            del records[index]
        else:
            del records[index:]
        db.execute("DELETE FROM events WHERE case_id = ?", (case_id,))
        prev = genesis_hash(case_id)
        for position, rec in enumerate(records):
            body = rec["body"]
            if recompute and position >= index:
                body["seq"] = position
                body["prev_hash"] = prev
                rec["hash"] = hash_body(body)
            text = rec.get("body_text") or canonical_bytes(body).decode()
            db.execute(
                "INSERT INTO events (case_id, seq, body, hash, mac) VALUES (?, ?, ?, ?, ?)",
                (case_id, body["seq"] if recompute else rec["seq"], text, rec["hash"], rec["mac"]),
            )
            prev = rec["hash"]
    finally:
        db.close()
