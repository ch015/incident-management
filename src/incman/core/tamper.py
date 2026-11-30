"""Tampering tool for checking the verifier against DESIGN.md §5.5.

Modes (K numbers from §5.5):

* ``edit`` K1: change one record's payload. With ``--seq 0 --recompute`` it is
  K7, a full rewrite.
* ``delete`` K2: remove one record.
* ``reorder`` K3: swap the record at ``seq`` with the next one.
* ``insert`` K4: insert a forged note after ``seq``.
* ``evidence`` K5: change the stored bytes of the evidence registered at
  ``seq`` (needs ``evidence_dir``). With recomputation (A1) the attacker also
  stores the new bytes under their new hash and rewrites the logged hash.
* ``timeshift`` K8: shift ``record_time`` and ``event_time`` of every record
  from ``seq`` on by ``shift_ms``, keeping them monotonic. A negative shift
  (backward) must start at seq 0. K8 includes forgery
  by the writer at write time (§5.5 ⑤), so this mode models the writer: it
  recomputes the chain, re-signs MACs with the writer's key (``signer``) and
  writes the forged hashes and record times into the anchor lines. The anchor
  service's own ``anchored_at`` stays true unless the attacker is A2.
* ``truncate`` K9: remove the record at ``seq`` and everything after it.

K6 (evidence forged before registration) is not a change to a stored log; the
experiment runner produces it by registering forged bytes (``custody.py``).

Attackers: A0 changes records without recomputing hashes (``recompute=False``).
A1 recomputes the chain from the tampered point (``recompute=True``) but holds
neither the anchor file nor the HMAC key, so later records keep stale MACs.
A2 is A1 plus write access to the anchor file (``rewrite_anchors=True``): every
anchor line for the case is rewritten to the tampered chain, and lines past
the new end are dropped. A2 also sets ``anchored_at`` to the anchored
record's (new) record time, so the time bounds hold for the forged chain.

The tool always writes copies (database, anchor file) and refuses to
overwrite its inputs.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

from .anchor import HmacSigner
from .canon import canonical_bytes
from .event import genesis_hash, hash_body

MODES = ("edit", "delete", "reorder", "insert", "evidence", "timeshift", "truncate")


class TamperError(ValueError):
    pass


def _check_target(src: Path, dst: Path) -> None:
    if dst.exists() or dst.resolve() == src.resolve():
        raise TamperError(f"refusing to overwrite {dst}")


def tamper_copy(
    src: Path,
    dst: Path,
    *,
    case_id: str,
    seq: int,
    mode: str,
    recompute: bool,
    anchors_in: Path | None = None,
    anchors_out: Path | None = None,
    rewrite_anchors: bool = False,
    evidence_dir: Path | None = None,
    signer: HmacSigner | None = None,
    shift_ms: int = 0,
) -> None:
    if mode not in MODES:
        raise TamperError(f"mode must be one of {MODES}")
    src, dst = Path(src), Path(dst)
    _check_target(src, dst)
    if rewrite_anchors and not recompute and mode != "timeshift":
        raise TamperError("rewriting anchors (A2) implies recomputation (A1)")
    if (rewrite_anchors or mode == "timeshift") and (anchors_in is None) != (anchors_out is None):
        raise TamperError("anchor rewriting needs both anchors_in and anchors_out")
    if anchors_out is not None:
        _check_target(Path(anchors_in), Path(anchors_out))
    if mode == "evidence" and evidence_dir is None:
        raise TamperError("mode evidence needs evidence_dir")
    shutil.copyfile(src, dst)
    db = sqlite3.connect(dst, isolation_level=None)
    try:
        db.execute("DROP TRIGGER IF EXISTS events_no_update")
        db.execute("DROP TRIGGER IF EXISTS events_no_delete")
        rows = db.execute("SELECT seq, body, hash, mac FROM events WHERE case_id = ? ORDER BY seq", (case_id,)).fetchall()
        if not any(r[0] == seq for r in rows):
            raise TamperError(f"case {case_id!r} has no record {seq}")
        records: list[dict[str, Any]] = [{"seq": r[0], "body": json.loads(r[1]), "hash": r[2], "mac": r[3]} for r in rows]
        index = next(i for i, r in enumerate(records) if r["seq"] == seq)
        resign = False
        if mode == "edit":
            records[index]["body"]["payload"] = {**records[index]["body"]["payload"], "tampered": True}
            if not recompute:
                records[index]["body_text"] = canonical_bytes(records[index]["body"]).decode()
        elif mode == "delete":
            del records[index]
        elif mode == "reorder":
            if index + 1 >= len(records):
                raise TamperError("reorder needs a record after seq")
            records[index], records[index + 1] = records[index + 1], records[index]
            t0 = records[index + 1]["body"]["record_time"]
            # Keep record times monotonic so only order, not time, gives it away.
            for r in (records[index], records[index + 1]):
                r["body"]["record_time"] = t0
                r["body"]["event_time"] = min(r["body"]["event_time"], t0)
                if not recompute:
                    r["body_text"] = canonical_bytes(r["body"]).decode()
        elif mode == "insert":
            base = records[index]["body"]
            forged_body = {
                **base,
                "seq": base["seq"] + 1,
                "type": "note_added",
                "actor": base["actor"],
                "payload": {"text": "inserted record"},
                "prev_hash": records[index]["hash"],
            }
            forged = {"seq": base["seq"] + 1, "body": forged_body, "hash": hash_body(forged_body), "mac": None}
            records.insert(index + 1, forged)
            index += 1
        elif mode == "evidence":
            body = records[index]["body"]
            if body["type"] != "evidence_registered":
                raise TamperError(f"record {seq} is not an evidence registration")
            old = body["payload"]["sha256"]
            path = Path(evidence_dir) / old
            data = bytearray(path.read_bytes())
            data[-1] ^= 0xFF
            if recompute:
                import hashlib

                new = hashlib.sha256(bytes(data)).hexdigest()
                (Path(evidence_dir) / new).write_bytes(bytes(data))
                path.unlink()
                body["payload"] = {**body["payload"], "sha256": new}
            else:
                path.write_bytes(bytes(data))
                index = len(records)  # the log itself is unchanged
        elif mode == "timeshift":
            if shift_ms == 0:
                raise TamperError("timeshift needs a non-zero shift_ms")
            if shift_ms < 0 and index > 0:
                raise TamperError("a backward shift must start at seq 0, or record times would decrease")
            if shift_ms < 0 and min(r["body"]["event_time"] for r in records) + shift_ms < 0:
                raise TamperError("backward shift would make times negative")
            for r in records[index:]:
                r["body"]["record_time"] += shift_ms
                r["body"]["event_time"] += shift_ms
            recompute = True  # the writer forges at write time
            resign = signer is not None
        else:  # truncate
            del records[index:]
        db.execute("DELETE FROM events WHERE case_id = ?", (case_id,))
        prev = genesis_hash(case_id)
        for position, rec in enumerate(records):
            body = rec["body"]
            if recompute and position >= index:
                body["seq"] = position
                body["prev_hash"] = prev
                rec["hash"] = hash_body(body)
                if resign:
                    rec["mac"] = signer(case_id, position, rec["hash"])  # type: ignore[misc]
            text = rec.get("body_text") or canonical_bytes(body).decode()
            # Without recomputation the row keys follow the rows the attacker
            # moved (insert, reorder) or keep their old values (edit, delete).
            row_seq = body["seq"] if recompute else (position if mode in ("insert", "reorder") else rec["seq"])
            rec["row_seq"] = row_seq
            db.execute(
                "INSERT INTO events (case_id, seq, body, hash, mac) VALUES (?, ?, ?, ?, ?)",
                (case_id, row_seq, text, rec["hash"], rec["mac"]),
            )
            prev = rec["hash"]
        final = [(r["row_seq"], r["hash"], r["body"]["record_time"]) for r in records]
    finally:
        db.close()
    if anchors_out is not None:
        _rewrite_anchor_file(
            Path(anchors_in),  # type: ignore[arg-type]
            Path(anchors_out),
            case_id,
            final,
            rewrite_hashes=rewrite_anchors or mode == "timeshift",
            full_rewrite=rewrite_anchors,
        )


def _rewrite_anchor_file(
    src: Path,
    dst: Path,
    case_id: str,
    final: list[tuple[int, str, int]],
    *,
    rewrite_hashes: bool,
    full_rewrite: bool,
) -> None:
    by_seq = {s: (h, t) for s, h, t in final}
    out = []
    for line in src.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        data = json.loads(line)
        if data.get("case_id") == case_id and rewrite_hashes:
            if data["seq"] not in by_seq:
                continue  # A2 drops lines past the new end
            data["hash"], data["record_time"] = by_seq[data["seq"]]
            if full_rewrite and "anchored_at" in data:
                # A2 also controls the anchor service's clock field; the record
                # time of the anchored record satisfies every bound.
                data["anchored_at"] = data["record_time"]
        out.append(canonical_bytes(data) + b"\n")
    dst.write_bytes(b"".join(out))
