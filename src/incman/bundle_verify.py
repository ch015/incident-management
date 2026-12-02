#!/usr/bin/env python3
"""Independent verifier for an incman case bundle (v0.3). Standard library only.

    python3 verify_bundle.py BUNDLE_DIR [--anchors TRUSTED_ANCHORS.jsonl]
                                        [--mac-key-file KEY] [--json]

This file is copied into every bundle that ``incman export`` writes, so a
reviewer can check a case without installing incman. It does not import
incman. It re-implements, independently of the writer's code path:

* RFC 8785 (JCS) serialisation for the subset incman writes (objects,
  arrays, strings, integers, booleans; no floating point), used to check that
  each stored body is canonical and to rebuild the genesis hash;
* the hash chain: SHA-256 of each body, ``prev_hash`` links from the
  per-case genesis hash, ``seq`` positions, ``case_id``, and time order;
* H anchors: each anchor's (seq, hash, count) and its ``anchored_at`` bound;
* M: per-record HMAC-SHA-256 over JCS({case_id, seq, hash}) when a key is given;
* evidence: every registered SHA-256 against the bytes in ``evidence/``.

It does not re-check playbook rules (gates, skips); ``incman verify-bundle``
does that as well. Trust: anchors and the key inside the bundle come from the
same place as the log. Pass ``--anchors`` with a copy kept elsewhere (and the
key from the verifier's side) for a check an attacker who rewrote the bundle
cannot pass. Exit codes: 0 OK, 1 FAILED, 2 error.
"""

from __future__ import annotations

import argparse
import bisect
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any

GENESIS_TAG = "incman/genesis/v0"
BODY_FIELDS = ("seq", "case_id", "type", "actor", "event_time", "record_time", "payload", "prev_hash")
MAX_SAFE = 2**53 - 1


class NotCanonical(ValueError):
    pass


def _jcs_string(s: str) -> str:
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or 0xD800 <= o <= 0xDFFF:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def jcs(value: Any) -> str:
    """RFC 8785 for objects, arrays, strings, integers in the IEEE-754 safe range, booleans and null.

    Fast path: the standard library encoder gives the same text when there are no
    floats or out-of-range integers and every output character is below U+D800
    (then code point order = UTF-16 order, and the escapes coincide). Otherwise
    the explicit serialiser below is used.
    """
    if _plain(value):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        if text.isascii() or max(text) < "\ud800":
            return text
    return _jcs(value)


def _plain(value: Any) -> bool:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return True
    if isinstance(value, int):
        return abs(value) <= MAX_SAFE
    if isinstance(value, list):
        return all(_plain(v) for v in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) for k in value) and all(_plain(v) for v in value.values())
    return False


def _jcs(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE:
            raise NotCanonical("integer outside the safe range")
        return str(value)
    if isinstance(value, float):
        raise NotCanonical("floating point numbers are not written by incman")
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(_jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_jcs_string(k) + ":" + _jcs(value[k]) for k in keys) + "}"
    raise NotCanonical(f"unsupported type {type(value).__name__}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def genesis_hash(case_id: str) -> str:
    return sha256_hex(jcs({"genesis": GENESIS_TAG, "case_id": case_id}).encode("utf-8"))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    out = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise SystemExit(f"error: {path}:{n}: invalid JSON ({exc.msg})")
    return out


def verify_bundle(bundle: Path, *, anchors_path: Path | None = None, key: bytes | None = None) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []

    def bad(code: str, seq: int | None, detail: str) -> None:
        findings.append({"code": code, "seq": seq, "detail": detail})

    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    case_id = manifest["case_id"]
    for rel, digest in sorted(manifest.get("files", {}).items()):
        p = bundle / rel
        if not p.is_file():
            bad("bundle_file_missing", None, rel)
        elif sha256_hex(p.read_bytes()) != digest:
            bad("bundle_file_changed", None, rel)

    records = _load_jsonl(bundle / "records.jsonl")
    expected_prev = genesis_hash(case_id)
    hashes: dict[int, str] = {}
    times: list[tuple[int, int]] = []
    registered: list[tuple[int, str, str]] = []
    last_time = None
    for pos, rec in enumerate(records):
        seq, text, digest = rec.get("seq"), rec.get("body"), rec.get("hash")
        if not isinstance(text, str) or not isinstance(digest, str) or not isinstance(seq, int):
            bad("malformed", seq if isinstance(seq, int) else pos, "record needs seq, body and hash")
            continue
        hashes[seq] = digest
        if seq != pos:
            bad("seq_gap", seq, f"seq {seq} at position {pos}")
        if sha256_hex(text.encode("utf-8")) != digest:
            bad("hash_mismatch", seq, "stored hash does not match the body")
        try:
            body = json.loads(text)
            if jcs(body) != text:
                bad("not_canonical", seq, "body is not in RFC 8785 form")
        except (json.JSONDecodeError, NotCanonical, UnicodeEncodeError) as exc:
            bad("malformed", seq, str(exc))
            expected_prev = digest
            continue
        if not isinstance(body, dict) or set(body) != set(BODY_FIELDS):
            bad("malformed", seq, "body fields")
            expected_prev = digest
            continue
        if body["prev_hash"] != expected_prev:
            bad("chain_break", seq, "prev_hash does not match the previous record")
        if body["seq"] != seq:
            bad("seq_mismatch", seq, "body seq differs from the record seq")
        if body["case_id"] != case_id:
            bad("case_mismatch", seq, "record belongs to another case")
        et, rt = body["event_time"], body["record_time"]
        if isinstance(et, int) and isinstance(rt, int):
            if et > rt:
                bad("time_order", seq, "event_time is later than record_time")
            if last_time is not None and rt < last_time:
                bad("time_regression", seq, "record_time decreased")
            last_time = rt
            times.append((seq, rt))
        if body["type"] == "evidence_registered" and isinstance(body["payload"], dict):
            p = body["payload"]
            registered.append((seq, str(p.get("evidence_id")), str(p.get("sha256"))))
        if key is not None:
            mac = rec.get("mac")
            want = hmac.new(key, jcs({"case_id": case_id, "seq": seq, "hash": digest}).encode("utf-8"), hashlib.sha256).hexdigest()
            if not isinstance(mac, str):
                bad("mac_missing", seq, "record has no MAC")
            elif not hmac.compare_digest(want, mac):
                bad("mac_mismatch", seq, "MAC does not match")
        expected_prev = digest

    anchor_file = anchors_path or (bundle / "anchors.jsonl")
    anchors = [a for a in _load_jsonl(anchor_file) if a.get("case_id") == case_id] if anchor_file.is_file() else []
    head = records[-1]["seq"] if records else None
    matched = 0
    # prefix max / suffix min of record_time, so each anchor bound is O(log n) unless it fails
    pmax: list[int] = []
    for _, t in times:
        pmax.append(t if not pmax else max(pmax[-1], t))
    smin = [0] * len(times)
    for i in range(len(times) - 1, -1, -1):
        smin[i] = times[i][1] if i == len(times) - 1 else min(smin[i + 1], times[i][1])
    tseqs = [q for q, _ in times]
    for a in anchors:
        seq = a.get("seq")
        if a.get("count") != (seq + 1 if isinstance(seq, int) else None):
            bad("anchor_malformed", seq, "count != seq + 1")
        if seq not in hashes:
            bad("anchor_beyond_log" if head is None or seq > head else "anchor_mismatch", seq, f"log ends at {head}")
        elif hashes[seq] != a.get("hash"):
            bad("anchor_mismatch", seq, "hash differs from the anchor")
        else:
            matched += 1
            at = a.get("anchored_at")
            if isinstance(at, int):
                cut = bisect.bisect_right(tseqs, seq)
                early = next((q for q, t in times[:cut] if t > at), None) if cut and pmax[cut - 1] > at else None
                late = next((q for q, t in times[cut:] if t < at), None) if cut < len(times) and smin[cut] < at else None
                for q in (early, late):
                    if q is not None:
                        bad("anchor_time_bound", q, f"record_time outside the bound of the anchor at seq {seq}")
    if not anchors:
        bad("anchor_none", None, f"no anchor for case {case_id} in {anchor_file.name}")

    evidence_dir = bundle / "evidence"
    included = manifest.get("evidence_included", True)
    checked = 0
    if included:
        for seq, eid, digest in registered:
            p = evidence_dir / digest
            if not p.is_file():
                bad("evidence_missing", seq, f"evidence {eid}: no file {digest[:16]}...")
                continue
            h = hashlib.sha256()
            with p.open("rb") as fh:
                while block := fh.read(1 << 20):
                    h.update(block)
            checked += 1
            if h.hexdigest() != digest:
                bad("evidence_mismatch", seq, f"evidence {eid}: bytes do not hash to the logged sha256")
    findings.sort(key=lambda f: (f["seq"] if isinstance(f["seq"], int) else -1, f["code"]))
    return {
        "case_id": case_id, "ok": not findings, "records": len(records), "head_seq": head,
        "head_hash": records[-1].get("hash") if records else None, "anchors_checked": len(anchors), "anchors_matched": matched,
        "anchor_source": str(anchor_file), "hmac_checked": key is not None, "evidence_checked": checked if included else "not included",
        "findings": findings,
    }


def _read_key(path: str) -> bytes:
    text = Path(path).read_text(encoding="utf-8").strip()
    try:
        key = bytes.fromhex(text)
    except ValueError:
        raise SystemExit("error: key file must hold hex") from None
    if len(key) < 32:
        raise SystemExit("error: key must be at least 32 bytes")
    return key


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verify an incman case bundle without incman installed.")
    ap.add_argument("bundle", help="bundle directory written by: incman export")
    ap.add_argument("--anchors", help="trusted copy of the anchor file (default: the bundle's anchors.jsonl)")
    ap.add_argument("--mac-key-file", help="hex HMAC key (method M); without it MACs are not checked")
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    args = ap.parse_args(argv)
    bundle = Path(args.bundle)
    if not (bundle / "manifest.json").is_file() or not (bundle / "records.jsonl").is_file():
        print(f"error: {bundle} is not an incman bundle (manifest.json and records.jsonl required)", file=sys.stderr)
        return 2
    try:
        result = verify_bundle(bundle, anchors_path=Path(args.anchors) if args.anchors else None,
                               key=_read_key(args.mac_key_file) if args.mac_key_file else None)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"case {result['case_id']}: {result['records']} records; anchors {result['anchors_matched']}/{result['anchors_checked']} matched "
              f"({result['anchor_source']}); HMAC {'checked' if result['hmac_checked'] else 'not checked (no key)'}; evidence files checked: {result['evidence_checked']}")
        if result["ok"]:
            print(f"OK  head seq {result['head_seq']} hash {result['head_hash']}")
        else:
            print(f"FAILED  {len(result['findings'])} finding(s)")
            for f in result["findings"]:
                print(f"  seq {f['seq']}: {f['code']}: {f['detail']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
