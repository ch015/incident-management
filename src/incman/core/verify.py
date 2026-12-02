"""Integrity verifier for one case's log (DESIGN.md §5.5).

Checks, in order, for every stored record:

* the body parses and is canonical (stored text == JCS of the parsed body);
* ``seq`` in the body equals its position and the row key; ``case_id`` matches;
* the stored hash equals SHA-256(JCS(body))            -> ``hash_mismatch``;
* ``prev_hash`` equals the previous stored hash         -> ``chain_break``;
* ``record_time`` does not decrease, ``event_time <= record_time``;
* with an HMAC key: the record's MAC                   -> ``mac_missing`` / ``mac_mismatch``;
* with H anchors: each anchor's (seq, hash, count)      -> ``anchor_mismatch`` /
  ``anchor_beyond_log`` (the log ends before an anchored record: truncation);
  an anchor file with no line for this case is ``anchor_none``, never OK;
* with H anchors that carry ``anchored_at`` (v0.2): records up to the anchored
  seq must have ``record_time <= anchored_at`` and later records
  ``record_time >= anchored_at``                        -> ``anchor_time_bound``;
* with an evidence store (v0.2): each ``evidence_registered`` hash must name a
  stored item whose bytes hash to it -> ``evidence_missing`` /
  ``evidence_mismatch``.

Localisation: ``first_bad_seq`` comes from record-level findings only. When
only H anchors disagree, the change lies after the last matching anchor and
at or before the first mismatching one; that interval is ``suspect_range``.
Records after the last anchor are not covered by H (DESIGN.md §5.5 ①⑥) and are
counted in ``records_after_last_anchor``.

What it cannot see is spelled out in DESIGN.md §5.5: tampering before
recording (K6), consistent time forgery (K8), truncation after the last anchor
(K9), and a full rewrite by an attacker who can recompute hashes when no
anchor or key is outside their reach (A1·N, A2·H).
"""

from __future__ import annotations

import bisect
import json
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING, Any

from .anchor import AnchorRecord, HmacSigner
from .canon import CanonicalizationError, canonical_bytes, sha256_hex
from .event import BODY_FIELDS, body_errors, genesis_hash
from .store import RawRecord

if TYPE_CHECKING:
    from ..evidence.store import EvidenceStore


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
    anchors_given: bool = False
    anchors_matched: int = 0
    records_after_last_anchor: int | None = None
    suspect_range: tuple[int, int] | None = None

    @property
    def ok(self) -> bool:
        return not self.findings

    @property
    def first_bad_seq(self) -> int | None:
        seqs = [f.seq for f in self.findings if f.seq is not None and f.code not in ANCHOR_CODES]
        return min(seqs) if seqs else None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["ok"] = self.ok
        data["first_bad_seq"] = self.first_bad_seq
        return data


ANCHOR_CODES = frozenset({"anchor_mismatch", "anchor_beyond_log", "anchor_malformed", "anchor_none", "anchor_time_bound"})


def verify_records(
    case_id: str,
    records: Sequence[RawRecord],
    *,
    anchors: Sequence[AnchorRecord] | None = None,
    signer: HmacSigner | None = None,
    evidence: "EvidenceStore | None" = None,
) -> VerifyReport:
    findings: list[Finding] = []
    stored_hashes: dict[int, str] = {}
    record_times: dict[int, int] = {}
    registered: list[tuple[int, str, str]] = []  # (seq, evidence_id, sha256)
    expected_prev = genesis_hash(case_id)
    last_record_time: int | None = None

    for position, rec in enumerate(records):
        stored_hashes[rec.seq] = rec.hash
        if rec.seq != position:
            findings.append(Finding("seq_gap", rec.seq, f"row seq {rec.seq} at position {position}"))
        try:
            body = json.loads(rec.body)
            canonical = canonical_bytes(body)
        except (ValueError, CanonicalizationError) as exc:
            findings.append(Finding("malformed", rec.seq, str(exc)))
            expected_prev = rec.hash
            continue
        errors = body_errors(body)
        if errors:
            findings.append(Finding("malformed", rec.seq, "; ".join(errors)))
        if canonical != rec.body.encode("utf-8"):
            findings.append(Finding("not_canonical", rec.seq, "stored body is not in canonical form"))
        if sha256_hex(canonical) != rec.hash:  # = hash_body(body), without serialising twice
            findings.append(Finding("hash_mismatch", rec.seq, "stored hash does not match the body"))
        if not isinstance(body, dict) or set(body) != set(BODY_FIELDS):
            expected_prev = rec.hash
            continue
        if body["prev_hash"] != expected_prev:
            findings.append(Finding("chain_break", rec.seq, "prev_hash does not match the previous record"))
        if body["seq"] != rec.seq:
            findings.append(Finding("seq_mismatch", rec.seq, f"body seq {body['seq']!r} != row seq {rec.seq}"))
        if body["case_id"] != case_id or rec.case_id != case_id:
            findings.append(Finding("case_mismatch", rec.seq, "record belongs to another case"))
        if not errors:  # time checks need integer times
            if body["event_time"] > body["record_time"]:
                findings.append(Finding("time_order", rec.seq, "event_time is later than record_time"))
            if last_record_time is not None and body["record_time"] < last_record_time:
                findings.append(Finding("time_regression", rec.seq, "record_time decreased"))
            last_record_time = body["record_time"]
            record_times[rec.seq] = body["record_time"]
            if body["type"] == "evidence_registered":
                p = body["payload"]
                if isinstance(p.get("sha256"), str) and isinstance(p.get("evidence_id"), str):
                    registered.append((rec.seq, p["evidence_id"], p["sha256"]))
        if signer is not None:
            if rec.mac is None:
                findings.append(Finding("mac_missing", rec.seq, "record has no MAC"))
            elif not isinstance(rec.mac, str) or not signer.check(case_id, rec.seq, rec.hash, rec.mac):
                findings.append(Finding("mac_mismatch", rec.seq, "MAC does not match"))
        expected_prev = rec.hash

    head_seq = records[-1].seq if records else None
    mine = sorted((a for a in anchors or () if a.case_id == case_id), key=lambda a: (a.seq, a.line))
    matched: list[int] = []
    bad: list[int] = []
    for anchor in mine:
        if anchor.count != anchor.seq + 1:
            findings.append(Finding("anchor_malformed", anchor.seq, f"anchor line {anchor.line}: count != seq + 1"))
        if anchor.seq not in stored_hashes:
            bad.append(anchor.seq)
            if head_seq is None or anchor.seq > head_seq:
                findings.append(
                    Finding("anchor_beyond_log", anchor.seq, f"anchor line {anchor.line}: log ends at {head_seq}")
                )
            else:
                findings.append(Finding("anchor_mismatch", anchor.seq, f"anchor line {anchor.line}: record missing"))
        elif stored_hashes[anchor.seq] != anchor.hash:
            bad.append(anchor.seq)
            findings.append(Finding("anchor_mismatch", anchor.seq, f"anchor line {anchor.line}: hash differs"))
        else:
            matched.append(anchor.seq)
    # Prefix max / suffix min of record_time make each anchor O(1) unless it is
    # violated (v0.3: workspaces anchor after every operation, so anchors ~ records).
    timed = list(record_times.items())  # in log order
    prefix_max: list[int] = []
    for _, t in timed:
        prefix_max.append(t if not prefix_max else max(prefix_max[-1], t))
    suffix_min: list[int] = [0] * len(timed)
    for i in range(len(timed) - 1, -1, -1):
        suffix_min[i] = timed[i][1] if i == len(timed) - 1 else min(suffix_min[i + 1], timed[i][1])
    seqs = [q for q, _ in timed]
    for anchor in mine:
        if anchor.anchored_at is None or anchor.seq not in stored_hashes:
            continue
        cut = bisect.bisect_right(seqs, anchor.seq)  # timed[:cut] have q <= anchor.seq
        early: list[int] = []
        late: list[int] = []
        if cut and prefix_max[cut - 1] > anchor.anchored_at:
            early = [q for q, t in timed[:cut] if t > anchor.anchored_at][:1]
        if cut < len(timed) and suffix_min[cut] < anchor.anchored_at:
            late = [q for q, t in timed[cut:] if t < anchor.anchored_at][:1]
        for q in early + late:
            findings.append(
                Finding("anchor_time_bound", q, f"record_time of seq {q} is outside the bound set by anchor line {anchor.line}")
            )
    if evidence is not None:
        from ..evidence.store import EvidenceError

        for seq_, eid, digest in registered:
            try:
                present = evidence.exists(digest)
            except EvidenceError:
                present = False
            if not present:
                findings.append(Finding("evidence_missing", seq_, f"evidence {eid}: no stored bytes for {digest[:16]}..."))
                continue
            if not evidence.verify_item(digest):
                findings.append(Finding("evidence_mismatch", seq_, f"evidence {eid}: stored bytes do not hash to the logged sha256"))
    if anchors is not None and not mine:
        findings.append(Finding("anchor_none", None, f"anchor file has no anchor for case {case_id!r}"))
    suspect_range = None
    if bad:
        first_bad = min(bad)
        good_before = [m for m in matched if m < first_bad]
        suspect_range = ((max(good_before) + 1) if good_before else 0, first_bad)
    after_last = None
    if anchors is not None:
        last = max(matched) if matched else -1
        after_last = max(0, (head_seq if head_seq is not None else -1) - last)

    findings.sort(key=lambda f: (f.seq if f.seq is not None else -1, f.code))
    return VerifyReport(
        case_id=case_id,
        records=len(records),
        head_seq=head_seq,
        head_hash=records[-1].hash if records else None,
        anchors_checked=len(mine),
        macs_checked=signer is not None,
        findings=findings,
        anchors_given=anchors is not None,
        anchors_matched=len(matched),
        records_after_last_anchor=after_last,
        suspect_range=suspect_range,
    )
