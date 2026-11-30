"""Ground-truth and matcher quality tools (DESIGN.md §5.4 step 3, §6.8).

These need people. v0.2 ships the tools and forms; no second annotator and no
judges have taken part yet, so no agreement or matcher accuracy is reported.

* ``truth_agreement(a, b)``: two independently written truth files (the
  ``truth`` block of a template) -> Jaccard of R_s, weighted kappa of weights
  on shared steps (quadratic weights over the ordinal levels 1 < 3 < 9), and
  Cohen's kappa of precedence decisions over all ordered pairs of shared steps.
* ``judging_sheet(...)``: a CSV of free-text actions with the matcher's
  assignment and empty columns for two judges.
* ``matcher_accuracy(rows)``: precision and recall of the matcher per
  condition against items where both judges agree, plus the judges' kappa.
"""

from __future__ import annotations

import csv
import io
from collections import Counter
from collections.abc import Iterable
from typing import Any

LEVELS = (1, 3, 9)


def cohen_kappa(a: list[Any], b: list[Any]) -> float | None:
    if not a or len(a) != len(b):
        return None
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum(ca[k] * cb[k] for k in set(ca) | set(cb)) / (n * n)
    return None if pe == 1 else (po - pe) / (1 - pe)


def weighted_kappa(a: list[int], b: list[int]) -> float | None:
    if not a or len(a) != len(b):
        return None
    idx = {v: i for i, v in enumerate(LEVELS)}
    k = len(LEVELS)
    n = len(a)
    w = [[((i - j) ** 2) / ((k - 1) ** 2) for j in range(k)] for i in range(k)]
    obs = [[0.0] * k for _ in range(k)]
    for x, y in zip(a, b):
        obs[idx[x]][idx[y]] += 1 / n
    ra = [sum(r) for r in obs]
    cb = [sum(obs[i][j] for i in range(k)) for j in range(k)]
    num = sum(w[i][j] * obs[i][j] for i in range(k) for j in range(k))
    den = sum(w[i][j] * ra[i] * cb[j] for i in range(k) for j in range(k))
    return None if den == 0 else 1 - num / den


def truth_agreement(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    sa, sb = set(a["steps"]), set(b["steps"])
    shared = sorted(sa & sb)
    jac = len(sa & sb) / len(sa | sb) if sa | sb else None
    wk = weighted_kappa([a["steps"][s]["weight"] for s in shared], [b["steps"][s]["weight"] for s in shared])
    pa = {tuple(p) for p in a.get("precedence", [])}
    pb = {tuple(p) for p in b.get("precedence", [])}
    pairs = [(x, y) for x in shared for y in shared if x != y]
    ck = cohen_kappa([p in pa for p in pairs], [p in pb for p in pairs])
    return {"steps_a": len(sa), "steps_b": len(sb), "jaccard": jac, "weight_kappa_quadratic": wk, "precedence_kappa": ck, "only_a": sorted(sa - sb), "only_b": sorted(sb - sa)}


SHEET_FIELDS = ["item", "condition", "family", "text", "matcher_steps", "judge_1", "judge_2"]


def judging_sheet(items: Iterable[dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=SHEET_FIELDS, lineterminator="\n")
    w.writeheader()
    for i, it in enumerate(items, start=1):
        w.writerow({"item": i, "condition": it["condition"], "family": it["family"], "text": it["text"], "matcher_steps": " ".join(it["matcher_steps"]) or "none", "judge_1": "", "judge_2": ""})
    return buf.getvalue()


def matcher_accuracy(rows: list[dict[str, str]]) -> dict[str, Any]:
    judged = [r for r in rows if r.get("judge_1", "").strip() and r.get("judge_2", "").strip()]
    if not judged:
        return {"judged_items": 0, "status": "no judgments yet"}
    kappa = cohen_kappa([r["judge_1"].strip() for r in judged], [r["judge_2"].strip() for r in judged])
    out: dict[str, Any] = {"judged_items": len(judged), "judge_kappa": kappa, "by_condition": {}}
    for cond in sorted({r["condition"] for r in judged}):
        tp = fp = fn = 0
        for r in judged:
            if r["condition"] != cond or r["judge_1"].strip() != r["judge_2"].strip():
                continue
            gold = set() if r["judge_1"].strip() == "none" else set(r["judge_1"].split())
            got = set() if r["matcher_steps"] == "none" else set(r["matcher_steps"].split())
            tp += len(gold & got)
            fp += len(got - gold)
            fn += len(gold - got)
        out["by_condition"][cond] = {
            "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "agreed_items": sum(1 for r in judged if r["condition"] == cond and r["judge_1"].strip() == r["judge_2"].strip()),
        }
    return out
