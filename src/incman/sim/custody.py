"""RQ3 experiment: run every cell of the expected detection matrix (DESIGN.md §5.5).

For each tamper type K, attacker A and anchor method N/H/M the runner builds a
fresh synthetic log, tampers with a copy, runs the verifier with the inputs
that anchor method gives it, and compares "detected?" with
``specs/custody/matrix.yaml``. Conditional cells are run as two sub-cases:
the change before the last anchor (``early``) and after it (``late``); for K8
``early`` means forged times that leave the anchor bounds by a forward shift,
``back`` a backward shift of the whole log (review V-m8), ``late`` a forward
shift after the last anchor (inside the bounds).

K8 is modelled as forgery by the writer in every attacker column (§5.5 ⑤):
chain recomputed, MACs re-signed, anchor hashes rewritten. The columns
therefore differ only in whether the attacker can also rewrite the anchor
service's ``anchored_at`` (A2). The K8 row checks the time-bound mechanism,
not the A0/A1 capability definitions.

Inputs per method: N = log only; H = log + anchor file; M = log + HMAC key.
The evidence store is always given, because checking bytes against logged
hashes needs no secret (§5.5 ②).

Metrics (§6.4): Matrix Agreement, Localization Accuracy (exact first bad
record, or the anchor range containing it), False Alarm Rate on untampered
logs, and verification time per log (reference only).
"""

from __future__ import annotations

import calendar
import json
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

import yaml

from ..case.engine import CaseEngine
from ..core.anchor import HeadAnchorSink, HmacSigner, read_anchors
from ..core.clock import MINUTE, VirtualClock
from ..core.seeds import derive_seed
from ..core.store import EventStore
from ..core.tamper import tamper_copy
from ..core.verify import ANCHOR_CODES, verify_records
from ..evidence.store import EvidenceStore, synthetic_evidence

START_MS = calendar.timegm((2026, 2, 2, 9, 0, 0)) * 1000
CASE_ID = "case-custody"
INTERVAL = 8
N_RECORDS = 30  # anchors at seq 7, 15, 23; seq 24..29 are after the last anchor
EARLY = {"seq": 10, "evidence_seq": 3}
LATE = {"seq": 26, "evidence_seq": 25}
SHIFT_MS = 24 * 60 * MINUTE  # one day, enough to leave the anchor bounds

K_MODES = {
    "K1": "edit",
    "K2": "delete",
    "K3": "reorder",
    "K4": "insert",
    "K5": "evidence",
    "K6": None,
    "K7": "edit",
    "K8": "timeshift",
    "K9": "truncate",
}


@dataclass
class CellResult:
    k: str
    column: str
    case: str
    expected: str
    expected_detect: bool | None
    detected: bool
    agree: bool | None
    codes: list[str]
    target_seq: int | None
    first_bad_seq: int | None
    suspect_range: list[int] | None
    localization: str


def load_matrix(path: Path) -> dict[str, dict[str, str]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    cols = data["columns"]
    return {k: dict(zip(cols, row, strict=True)) for k, row in data["rows"].items()}


def _mac_key(seed: int) -> bytes:
    return derive_seed(seed, "custody-key").to_bytes(8, "big") * 4


def build_base(workdir: Path, seed: int, *, forged_evidence: bool = False) -> dict[str, Any]:
    """A case left open, so some records lie after the last anchor."""
    workdir.mkdir(parents=True, exist_ok=True)
    clock = VirtualClock(START_MS)
    signer = HmacSigner(_mac_key(seed))
    sink = HeadAnchorSink(workdir / "anchors.jsonl", interval=INTERVAL, clock=clock.now)
    ev = EvidenceStore(workdir / "evidence")
    with EventStore(workdir / "case.sqlite", mac=signer, observers=[sink]) as store:
        engine = CaseEngine.open(store, clock, CASE_ID, title="custody matrix base log (synthetic)", actor="analyst-1", gate="none")
        n = 1
        while n < N_RECORDS:
            clock.advance(MINUTE)
            if n in (EARLY["evidence_seq"], LATE["evidence_seq"]):
                eid = f"ev-{n}"
                data = synthetic_evidence(seed, eid, 2048)
                if forged_evidence:
                    data = synthetic_evidence(seed, eid + "-forged-before-registration", 2048)
                item = ev.put(data)
                engine.register_evidence(eid, sha256=item.sha256, size=item.size, actor="analyst-1", description="synthetic disk image")
            else:
                engine.add_note(f"synthetic note {n}", actor="analyst-1")
            n += 1
    return {"signer": signer, "dir": workdir}


def _expected(value: str, k: str, case: str) -> bool | None:
    if value == "detect":
        return True
    if value == "miss":
        return False
    if value == "n/a":
        return None
    return case in ("early", "back")  # cond-anchor and cond-bound


def _target(k: str, case: str) -> int:
    pos = EARLY if case == "early" else LATE
    if k == "K7" or case == "back":
        return 0
    if k == "K5":
        return pos["evidence_seq"]
    return pos["seq"]


def _first_damaged(k: str, target: int) -> int | None:
    if k == "K4":
        return target + 1
    if k in ("K6", "K8", "K9"):
        return None
    return target


def run_cell(base: dict[str, Any], tmp: Path, k: str, column: str, case: str, expected_value: str) -> CellResult:
    attacker, method = column.split("-")
    work = tmp / f"{k}-{column}-{case}"
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(base["dir"], work / "src")
    src = work / "src"
    db, anchors, evdir = work / "case.sqlite", work / "anchors.jsonl", src / "evidence"
    target = _target(k, case)
    mode = K_MODES[k]
    if mode is None:  # K6: forged before registration, log untouched
        shutil.copyfile(src / "case.sqlite", db)
        shutil.copyfile(src / "anchors.jsonl", anchors)
    else:
        recompute = attacker in ("A1", "A2") or k == "K7"
        a2 = attacker == "A2"
        needs_anchor_copy = a2 or mode == "timeshift"
        tamper_copy(
            src / "case.sqlite",
            db,
            case_id=CASE_ID,
            seq=target,
            mode=mode,
            recompute=recompute,
            anchors_in=src / "anchors.jsonl" if needs_anchor_copy else None,
            anchors_out=anchors if needs_anchor_copy else None,
            rewrite_anchors=a2,
            evidence_dir=evdir,
            signer=base["signer"],
            shift_ms=-SHIFT_MS if case == "back" else SHIFT_MS,
        )
        if not needs_anchor_copy:
            shutil.copyfile(src / "anchors.jsonl", anchors)
    with EventStore(db, readonly=True) as store:
        records = store.raw_records(CASE_ID)
    report = verify_records(
        CASE_ID,
        records,
        anchors=read_anchors(anchors, CASE_ID) if method == "H" else None,
        signer=base["signer"] if method == "M" else None,
        evidence=EvidenceStore(evdir),
    )
    detected = not report.ok
    expect = _expected(expected_value, k, case)
    damaged = _first_damaged(k, target)
    if not detected:
        loc = "n/a"
    elif damaged is None:
        loc = "no-record-truth"
    elif report.first_bad_seq is not None:
        loc = "exact" if report.first_bad_seq == damaged else f"off-by-{report.first_bad_seq - damaged}"
    elif report.suspect_range is not None:
        lo, hi = report.suspect_range
        loc = "range" if lo <= damaged <= hi else "range-miss"
    else:
        loc = "none"
    return CellResult(
        k=k,
        column=column,
        case=case,
        expected=expected_value,
        expected_detect=expect,
        detected=detected,
        agree=None if expect is None else (expect == detected),
        codes=sorted({f.code for f in report.findings}),
        target_seq=target,
        first_bad_seq=report.first_bad_seq,
        suspect_range=list(report.suspect_range) if report.suspect_range else None,
        localization=loc,
    )


def run_matrix(matrix_path: Path, out: Path, seed: int = 11, *, limit: int | None = None, deadline: float | None = None) -> dict[str, Any]:
    """``limit`` runs only the first N sub-cells (sample mode); ``deadline`` is a
    ``time.perf_counter()`` value after which no further sub-cell starts."""
    matrix = load_matrix(matrix_path)
    stopped = None
    planned = 0
    out.mkdir(parents=True, exist_ok=True)
    cells: list[CellResult] = []
    started = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="incman-custody-") as tmpname:
        tmp = Path(tmpname)
        base = build_base(tmp / "base", seed)
        forged = build_base(tmp / "base-forged", seed, forged_evidence=True)
        false_alarms = []
        for method in ("N", "H", "M"):
            with EventStore(base["dir"] / "case.sqlite", readonly=True) as store:
                rep = verify_records(
                    CASE_ID,
                    store.raw_records(CASE_ID),
                    anchors=read_anchors(base["dir"] / "anchors.jsonl", CASE_ID) if method == "H" else None,
                    signer=base["signer"] if method == "M" else None,
                    evidence=EvidenceStore(base["dir"] / "evidence"),
                )
            false_alarms.append({"method": method, "ok": rep.ok, "codes": sorted({f.code for f in rep.findings})})
        for k, row in matrix.items():
            for column, value in row.items():
                # Both positions for every type except K6 (no position) and K7
                # (always from seq 0); unconditional cells expect the same for both.
                cases = ["early"] if k in ("K6", "K7") else (["early", "late", "back"] if k == "K8" else ["early", "late"])
                if value == "n/a":
                    cells.append(CellResult(k, column, "-", value, None, False, None, [], None, None, None, "n/a"))
                    continue
                for case in cases:
                    planned += 1
                    if limit is not None and sum(c.agree is not None for c in cells) >= limit:
                        continue
                    if deadline is not None and time.perf_counter() > deadline:
                        stopped = stopped or f"time cap: stopped after {sum(c.agree is not None for c in cells)} sub-cells"
                        continue
                    b = forged if k == "K6" else base
                    cells.append(run_cell(b, tmp, k, column, case, value))
    elapsed = time.perf_counter() - started
    scored = [c for c in cells if c.agree is not None]
    detected = [c for c in scored if c.detected and c.expected_detect]
    with_truth = [c for c in detected if c.localization not in ("no-record-truth", "n/a")]
    result = {
        "format": "incman-custody-result/v0",
        "seed": seed,
        "log_records": N_RECORDS,
        "anchor_interval": INTERVAL,
        "cells_run": len(scored),
        "cells_planned": planned,
        "stopped": stopped,
        "sampled": limit is not None,
        "matrix_agreement": round(sum(c.agree for c in scored) / len(scored), 4) if scored else None,
        "disagreements": [asdict(c) for c in scored if not c.agree],
        "localization": {
            "detected_with_record_truth": len(with_truth),
            "exact": sum(c.localization == "exact" for c in with_truth),
            "range_contains": sum(c.localization == "range" for c in with_truth),
            "other": sorted({c.localization for c in with_truth} - {"exact", "range"}),
        },
        "false_alarm_rate": sum(not f["ok"] for f in false_alarms) / len(false_alarms),
        "false_alarm_checks": false_alarms,
        "cells": [asdict(c) for c in cells],
    }
    (out / "custody-matrix.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out / "custody-matrix.md").write_text(render_markdown(result, matrix), encoding="utf-8")
    result["elapsed_s"] = round(elapsed, 2)
    return result


def render_markdown(result: dict[str, Any], matrix: dict[str, dict[str, str]]) -> str:
    cols = list(next(iter(matrix.values())))
    by = {}
    for c in result["cells"]:
        by.setdefault((c["k"], c["column"]), []).append(c)
    sym = {True: "✓", False: "✗"}
    lines = [
        "# RQ3 expected detection matrix vs verifier (synthetic logs)",
        "",
        f"Matrix Agreement: **{result['matrix_agreement']}** over {result['cells_run']} sub-cells. "
        f"False Alarm Rate on untampered logs: {result['false_alarm_rate']}.",
        "",
        *([f"**Incomplete:** {result['cells_run']} of {result['cells_planned']} sub-cells ({result['stopped'] or 'sample'}).", ""] if result["stopped"] or result["sampled"] else []),
        "Each cell shows observed detection for the change before the last anchor / after it "
        "(K8: forward shift outside the bounds / forward shift after the last anchor / backward shift of the whole log). "
        "`!` marks a disagreement with the expectation.",
        "",
        "K8 is run as forgery by the writer in every column (chain, MACs and anchor hashes recomputed); the attacker columns "
        "differ only in whether `anchored_at` is rewritten too (A2). The K8 row tests the time-bound mechanism, not the A0/A1 definitions.",
        "",
        "| type | " + " | ".join(c.replace("-", "·") for c in cols) + " |",
        "|---|" + "---|" * len(cols),
    ]
    for k in matrix:
        row = []
        for col in cols:
            cs = by.get((k, col), [])
            if not cs or cs[0]["expected"] == "n/a":
                row.append("—")
                continue
            row.append("/".join(sym[c["detected"]] + ("" if c["agree"] else "!") for c in cs))
        lines.append(f"| {k} | " + " | ".join(row) + " |")
    loc = result["localization"]
    lines += [
        "",
        f"Localization (detected cells whose first damaged record is defined): {loc['exact']} exact, "
        f"{loc['range_contains']} by anchor range, of {loc['detected_with_record_truth']}; other outcomes: {', '.join(loc['other']) or 'none'}.",
        "",
    ]
    return "\n".join(lines)


__all__ = ["run_matrix", "load_matrix", "ANCHOR_CODES"]
