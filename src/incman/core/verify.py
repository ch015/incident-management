"""Integrity verifier for one case's log (DESIGN.md §5.5).

Checks, in order, for every stored record:

* the body parses and is canonical (stored text == JCS of the parsed body);
* ``seq`` in the body equals its position and the row key; ``case_id`` matches;
* the stored hash equals SHA-256(JCS(body))            -> ``hash_mismatch``;
* ``prev_hash`` equals the previous stored hash         -> ``chain_break``;
* ``record_time`` does not decrease, ``event_time <= record_time``;
* with an HMAC key: the record's MAC                   -> ``mac_missing`` / ``mac_mismatch``;
* with H anchors: each anchor's (seq, hash, count)      -> ``anchor_mismatch`` /
  ``anchor_beyond_log`` (the log ends before an anchored record: truncation).

What it cannot see is spelled out in DESIGN.md §5.5: tampering before
recording (K6), consistent time forgery (K8), truncation after the last anchor
(K9), and a full rewrite by an attacker who can recompute hashes when no
anchor or key is outside their reach (A1·N, A2·H).
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from .anchor import AnchorRecord, HmacSigner
from .canon import CanonicalizationError, canonical_bytes
from .event import BODY_FIELDS, genesis_hash, hash_body
from .store import RawRecord


@dataclass(frozen=True)
class Finding:
    code: str
    seq: int | None
    detail: str


@dataclass
class VerifyReport:
    case_id: str
    records: int
    head_seq: int | None
    head_hash: str | None
    anchors_checked: int
    macs_checked: bool
    findings: list[Finding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def first_bad_seq(self) -> int | None:
        seqs = [f.seq for f in self.findings if f.seq is not None]
        return min(seqs) if seqs else None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ok"] = self.ok
        data["first_bad_seq"] = self.first_bad_seq
        return data


def verify_records(
    case_id: str,
    records: Sequence[RawRecord],
    *,
    anchors: Sequence[AnchorRecord] | None = None,
    signer: HmacSigner | None = None,
) -> VerifyReport:
    findings: list[Finding] = []
    stored_hashes: dict[int, str] = {}
    expected_prev = genesis_hash(case_id)
    last_record_time: int | None = None

    for position, rec in enumerate(records):
        stored_hashes[rec.seq] = rec.hash
        if rec.seq != position:
            findings.append(Finding("seq_gap", rec.seq, f"row seq {rec.seq} at position {position}"))
        try:
            body = json.loads(rec.body)
            if not isinstance(body, dict) or set(body) != set(BODY_FIELDS):
                raise ValueError("unexpected body fields")
            canonical = canonical_bytes(body)
        except (ValueError, CanonicalizationError) as exc:
            findings.append(Finding("malformed", rec.seq, str(exc)))
            expected_prev = rec.hash
            continue
        if canonical != rec.body.encode("utf-8"):
            findings.append(Finding("not_canonical", rec.seq, "stored body is not in canonical form"))
        if body["seq"] != rec.seq:
            findings.append(Finding("seq_mismatch", rec.seq, f"body seq {body['seq']} != row seq {rec.seq}"))
        if body["case_id"] != case_id or rec.case_id != case_id:
            findings.append(Finding("case_mismatch", rec.seq, "record belongs to another case"))
        if hash_body(body) != rec.hash:
            findings.append(Finding("hash_mismatch", rec.seq, "stored hash does not match the body"))
        if body["prev_hash"] != expected_prev:
            findings.append(Finding("chain_break", rec.seq, "prev_hash does not match the previous record"))
        if body["event_time"] > body["record_time"]:
            findings.append(Finding("time_order", rec.seq, "event_time is later than record_time"))
        if last_record_time is not None and body["record_time"] < last_record_time:
            findings.append(Finding("time_regression", rec.seq, "record_time decreased"))
        last_record_time = body["record_time"]
        if signer is not None:
            if rec.mac is None:
                findings.append(Finding("mac_missing", rec.seq, "record has no MAC"))
            elif not signer.check(case_id, rec.seq, rec.hash, rec.mac):
                findings.append(Finding("mac_mismatch", rec.seq, "MAC does not match"))
        expected_prev = rec.hash

    head_seq = records[-1].seq if records else None
    for anchor in anchors or ():
        if anchor.case_id != case_id:
            continue
        if anchor.count != anchor.seq + 1:
            findings.append(Finding("anchor_malformed", anchor.seq, f"anchor line {anchor.line}: count != seq + 1"))
        if anchor.seq not in stored_hashes:
            if head_seq is None or anchor.seq > head_seq:
                findings.append(
                    Finding("anchor_beyond_log", anchor.seq, f"anchor line {anchor.line}: log ends at {head_seq}")
                )
            else:
                findings.append(Finding("anchor_mismatch", anchor.seq, f"anchor line {anchor.line}: record missing"))
        elif stored_hashes[anchor.seq] != anchor.hash:
            findings.append(Finding("anchor_mismatch", anchor.seq, f"anchor line {anchor.line}: hash differs"))

    findings.sort(key=lambda f: (f.seq if f.seq is not None else -1, f.code))
    return VerifyReport(
        case_id=case_id,
        records=len(records),
        head_seq=head_seq,
        head_hash=records[-1].hash if records else None,
        anchors_checked=sum(1 for a in anchors or () if a.case_id == case_id),
        macs_checked=signer is not None,
        findings=findings,
    )
