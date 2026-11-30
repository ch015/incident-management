"""Experiment runner: ``incman experiment run experiments/<name>.yaml``.

Config kinds:

* ``t2``: T2 rule-based responder over scenario variants × conditions × k
  repetitions, optionally over a parameter grid (``sweep``). Writes per-run
  scores (``runs.jsonl``), a summary with per-condition metrics and the
  pre-registered comparisons computed on T2 output (``summary.json``), and a
  Markdown report.
* ``exceptions``: the RQ4 grid (E0/E1/E2, §7.2) with per-point bootstrap CIs.
* ``custody``: the RQ3 detection matrix (§5.5).

Outputs are deterministic for a config (byte-identical ``runs.jsonl``,
``summary.json``, ``report.md``); wall-clock facts go to ``manifest.json``
only. ``--sample N`` runs a sample and prints an estimate for the full run:
the first N work items (T2, T3a), the first N sub-cells (custody), or N
replications per grid point (exceptions). ``--max-minutes`` (30 by default,
the project's limit for long runs) is checked before each work item, sub-cell
or grid point; when it is passed the runner stops, writes what it has with a
``stopped`` reason, and the CLI exits with 1.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import platform
import statistics
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Any

import yaml

from .. import __version__
from ..exceptions.sim import ExceptionParams, sweep
from ..scoring.run_score import score_run
from ..scoring.stats import (
    describe,
    family_paired_means,
    holm,
    kaplan_meier_median,
    log_or_none,
    sign_flip_test,
    variant_aggregate,
)
from .custody import run_matrix
from .scenario import Template, generate_variant, load_all
from .t2 import CONDITIONS, T2Params, run_t2

FORMAT = "incman-experiment/v0"


class ExperimentError(ValueError):
    pass


def _dump(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False, default=_round) + "\n"


def _round(x: Any) -> Any:
    raise TypeError(f"not serialisable: {type(x)}")


def _r(x: float | None, nd: int = 4) -> float | None:
    return None if x is None else round(float(x), nd)


def load_config(path: Path) -> dict[str, Any]:
    cfg = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if cfg.get("format") != FORMAT:
        raise ExperimentError(f"{path}: unknown experiment format")
    if cfg.get("kind") not in ("t2", "t3a", "exceptions", "custody"):
        raise ExperimentError(f"{path}: kind must be t2, t3a, exceptions or custody")
    return cfg


def _variants(templates: list[Template], split: str, families: list[str] | None) -> list[tuple[Template, dict[str, Any]]]:
    out = []
    for t in templates:
        if families and t.family not in families:
            continue
        for i in range(8):
            v = json.loads(generate_variant(t, i).to_json())
            if split in ("all", v["split"]):
                out.append((t, v))
    return out


def _grid(sweep_cfg: dict[str, list[Any]] | None) -> list[dict[str, Any]]:
    if not sweep_cfg:
        return [{}]
    keys = sorted(sweep_cfg)
    return [dict(zip(keys, combo)) for combo in itertools.product(*(sweep_cfg[k] for k in keys))]


# -- T2 -------------------------------------------------------------------------
def run_t2_experiment(cfg: dict[str, Any], root: Path, out: Path, sample: int | None, max_minutes: float) -> dict[str, Any]:
    templates = load_all(root)
    conditions = cfg.get("conditions", list(CONDITIONS))
    for c in conditions:
        if c not in CONDITIONS:
            raise ExperimentError(f"unknown condition {c}")
    reps = int(cfg.get("reps", 5))
    variants = _variants(templates, cfg.get("split", "test"), cfg.get("families"))
    points = _grid(cfg.get("sweep"))
    base = cfg.get("params") or {}
    work = [(p, t, v, c, k) for p in points for (t, v) in variants for c in conditions for k in range(reps)]
    total = len(work)
    if sample is not None:
        work = work[:sample]
    started = time.perf_counter()
    rows = []
    stopped = None
    for n, (point, t, v, cond, k) in enumerate(work, start=1):
        if (time.perf_counter() - started) > max_minutes * 60 and rows:
            stopped = f"time cap: stopped after {len(rows)} of {len(work)} runs (over {max_minutes} minutes)"
            break
        params = T2Params.from_dict({**base, **point})
        rec = run_t2(v, cond, k, t.playbook, params)
        score = score_run(v, cond, CONDITIONS[cond]["timeline"] == "manual", rec.events, rec.trace, t.matchers, t.signal_matchers)
        score.update({"rep": k, "point": point, "events": len(rec.events), "log_head": rec.events[-1].hash})
        rows.append(score)
    elapsed = time.perf_counter() - started
    out.mkdir(parents=True, exist_ok=True)
    with (out / "runs.jsonl").open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
    summary = {
        "experiment": cfg["name"],
        "tier": "T2",
        "runs": len(rows),
        "planned_runs": total,
        "sampled": sample is not None,
        "stopped": stopped,
        "conditions": conditions,
        "reps": reps,
        "variants": len(variants),
        "families": sorted({v["family"] for _, v in variants}),
        "points": [],
    }
    for point in points:
        prow = [r for r in rows if r["point"] == point]
        if prow:
            summary["points"].append({"params": point, **_summarise(prow, conditions, variants)})
    (out / "summary.json").write_text(_dump(summary), encoding="utf-8")
    (out / "report.md").write_text(_t2_report(cfg, summary), encoding="utf-8")
    return {"elapsed_s": elapsed, "runs": len(rows), "planned_runs": total, "summary": summary, "files": ["runs.jsonl", "summary.json", "report.md"], "ok": stopped is None}


METRICS_BINARY = {
    "critical_omission_run": lambda r: r["critical_omission_run"],
    "clean_containment": lambda r: r["clean_containment"],
    "sla_breach": lambda r: r["sla_breach"],
}
METRICS_CONT = {
    "omission_rate": lambda r: r["omission_rate"],
    "weighted_omission_rate": lambda r: r["weighted_omission_rate"],
    "critical_omission_rate": lambda r: r["critical_omission_rate"],
    "skip_rate": lambda r: r["skip_rate"],
    "order_violation_rate": lambda r: r["order_violation_rate"],
    "ttc_decl_min": lambda r: None if r["ttc_decl_ms"] is None else r["ttc_decl_ms"] / 60000,
    "ttr_min": lambda r: None if r["ttr_ms"] is None else r["ttr_ms"] / 60000,
    "tta_min": lambda r: None if r["tta_ms"] is None else r["tta_ms"] / 60000,
    "timeline_recall": lambda r: r["timeline"]["recall"],
    "timeline_precision": lambda r: r["timeline"]["precision"],
    "timestamp_error_median_min": lambda r: None if r["timeline"]["timestamp_error_median_ms"] is None else r["timeline"]["timestamp_error_median_ms"] / 60000,
    "time_semantics_error": lambda r: r["timeline"]["time_semantics_error"],
    "custody_completeness": lambda r: r["custody_completeness"],
}


def _summarise(rows: list[dict[str, Any]], conditions: list[str], variants) -> dict[str, Any]:
    family_of = {v["id"]: v["family"] for _, v in variants}
    linear = {v["id"] for _, v in variants if v["traits"].get("linear")}
    by_cond: dict[str, Any] = {}
    for c in conditions:
        rc = [r for r in rows if r["condition"] == c]
        entry: dict[str, Any] = {"runs": len(rc)}
        for name, f in METRICS_BINARY.items():
            vals = [f(r) for r in rc]
            entry[name] = _r(sum(vals) / len(vals)) if vals else None
        for name, f in METRICS_CONT.items():
            vals = [f(r) for r in rc if f(r) is not None]
            d = describe(vals)
            entry[name] = {"n": d["n"], "mean": _r(d["mean"]), "median": _r(d["median"]), "p90": _r(d["p90"])}
        km = kaplan_meier_median([((r["ttc_decl_ms"] if r["ttc_decl_ms"] is not None else 10**12) / 60000, r["ttc_decl_ms"] is not None) for r in rc])
        entry["ttc_decl_km_median_min"] = _r(km)
        entry["ended_by_t_max"] = sum(r["ended_by"] == "t_max" for r in rc)
        by_cond[c] = entry
    tests: dict[str, Any] = {}

    def comp(name, metric, binary, treat, control, direction, transform=None, subset=None):
        if treat not in conditions or control not in conditions:
            return
        rr = [r for r in rows if subset is None or r["variant"] in subset]
        agg = variant_aggregate(rr, metric, binary)
        fam = family_paired_means(agg, treat, control, family_of, transform)
        res = sign_flip_test(fam, direction=direction)
        tests[name] = {
            "metric": metric.__doc__ or name,
            "treat": treat,
            "control": control,
            "direction": direction,
            "families": res["families"],
            "family_mean_difference": _r(res["statistic"]),
            "p_one_sided": _r(res["p_one_sided"], 6),
            "permutations": res.get("permutations"),
            "ci95": [_r(x) for x in res["ci95"]] if res["ci95"] else None,
            "family_means": {k: _r(v) for k, v in fam.items()},
        }

    comp("H1_T2_analogue", METRICS_BINARY["critical_omission_run"], True, "C1-soft", "B1", "less")
    comp("H2_T2_analogue", METRICS_CONT["ttc_decl_min"], False, "C1-soft", "B1", "greater", transform=log_or_none, subset=linear)
    comp("H3", METRICS_CONT["timeline_recall"], False, "C2", "B1", "greater")
    comp("H3_aux_C3_vs_C1", METRICS_CONT["timeline_recall"], False, "C3-soft", "C1-soft", "greater")
    comp("H1_aux_C3_vs_C2", METRICS_BINARY["critical_omission_run"], True, "C3-soft", "C2", "less")
    comp("hard_gate_cost_ttc", METRICS_CONT["ttc_decl_min"], False, "C1-hard", "C1-soft", "greater")
    if "H2_T2_analogue" in tests and tests["H2_T2_analogue"]["families"]:
        # H2 tests the geometric-mean ratio against 0.85: H0 log ratio < log 0.85.
        agg = variant_aggregate([r for r in rows if r["variant"] in linear], METRICS_CONT["ttc_decl_min"], False)
        fam = family_paired_means(agg, "C1-soft", "B1", family_of, log_or_none)
        import math

        shifted = sign_flip_test(fam, direction="greater", shift=math.log(0.85))
        tests["H2_T2_analogue"]["geometric_mean_ratio"] = _r(math.exp(shifted["statistic"])) if shifted["statistic"] is not None else None
        tests["H2_T2_analogue"]["p_one_sided_vs_0.85"] = _r(shifted["p_one_sided"], 6)
    primary = {k: tests[k].get("p_one_sided_vs_0.85", tests[k]["p_one_sided"]) for k in ("H1_T2_analogue", "H2_T2_analogue", "H3") if k in tests}
    for k, adj in holm(primary).items():
        tests[k]["p_holm"] = _r(adj, 6)
    return {"by_condition": by_cond, "tests": tests}


def _fmt(x: Any, pct: bool = False) -> str:
    if x is None:
        return "NA"
    if isinstance(x, dict):
        x = x.get("median")
        if x is None:
            return "NA"
    return f"{100 * x:.1f}%" if pct else f"{x:.3g}" if isinstance(x, float) else str(x)


T2_INTRO = [
    "**Read this first.** T2 results are mechanical (DESIGN.md §7.1). The responder forgets a step with the same assumed",
    "probability in every condition, so omission differences between gated and ungated conditions show what the gate",
    "mechanism does to an assumed forgetting rate. They are **not** evidence for H1, which needs LLM (T3a) or human (T3b)",
    "responders. Timeline differences show the effect of the assumed manual-logging parameters (H3 is a T2 hypothesis",
    "within the swept ranges). No real model and no person took part.",
]
T3A_FIXTURE_INTRO = [
    "**No real model results.** This run replayed recorded fixtures produced by a scripted stand-in",
    "(`src/incman/llm/scripted.py`), not by a language model. It checks the T3a pipeline (loop, tools, gates, fixture",
    "replay, budget, scoring) only. The numbers describe the stand-in's fixed policy and must not be read as findings.",
]


def _t2_report(cfg: dict[str, Any], summary: dict[str, Any]) -> str:
    if summary["tier"] == "T2":
        title, intro = "T2 rule-based responder", T2_INTRO
    elif summary.get("real_model_results"):
        title, intro = "T3a LLM responder", [f"Real provider run ({summary['provider']}, model {summary['model']}). Budget: see summary.json."]
    else:
        title, intro = "T3a responder loop, fixture replay", T3A_FIXTURE_INTRO
    lines = [
        f"# {cfg['name']}: {title} (synthetic scenarios)",
        "",
        *intro,
        "",
        *([f"**Incomplete:** {summary['stopped']}.", ""] if summary.get("stopped") else []),
        f"Runs: {summary['runs']} of {summary['planned_runs']} planned ({'sample' if summary['sampled'] else 'full'}); "
        f"variants: {summary['variants']} from {len(summary['families'])} families; k = {summary['reps']}.",
        "",
    ]
    for point in summary["points"]:
        title = ", ".join(f"{k}={v}" for k, v in point["params"].items()) or "default parameters"
        lines += [f"## Parameters: {title}", ""]
        lines += [
            "| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |",
            "|---|---|---|---|---|---|---|---|---|---|---|---|",
        ]
        for c, e in point["by_condition"].items():
            lines.append(
                f"| {c} | {_fmt(e['critical_omission_run'], True)} | {_fmt(e['omission_rate'])} | {_fmt(e['skip_rate'])} | {_fmt(e['order_violation_rate'])} "
                f"| {_fmt(e['ttc_decl_km_median_min'])} | {_fmt(e['ttc_decl_min']['p90'])} | {_fmt(e['clean_containment'], True)} | {_fmt(e['timeline_recall'])} "
                f"| {_fmt(e['timeline_precision'])} | {_fmt(e['timestamp_error_median_min'])} | {_fmt(e['custody_completeness'])} |"
            )
        lines += ["", "| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |", "|---|---|---|---|---|---|"]
        for name, t in point["tests"].items():
            ci = f"[{_fmt(t['ci95'][0])}, {_fmt(t['ci95'][1])}]" if t["ci95"] else "NA"
            p = t.get("p_one_sided_vs_0.85", t["p_one_sided"])
            extra = f" (ratio {t['geometric_mean_ratio']})" if t.get("geometric_mean_ratio") is not None else ""
            lines.append(f"| {name}: {t['treat']} vs {t['control']} ({t['direction']}){extra} | {t['families']} | {_fmt(t['family_mean_difference'])} | {ci} | {_fmt(p)} | {_fmt(t.get('p_holm'))} |")
        lines.append("")
    lines += [
        "Notes: H2 uses the linear families only (S1, S8), so its exact test has 2^2 = 4 sign assignments and its smallest",
        "possible p is 0.25. H1 and H2 are labelled `T2_analogue` because their hypotheses are about T3a/T3b responders.",
        "",
    ]
    return "\n".join(lines)


# -- T3a (LLM responder) -------------------------------------------------------------
def build_provider(cfg: dict[str, Any], root: Path, allow_real: bool):
    from ..llm.provider import Budget, BudgetedProvider, CachingProvider, FixtureProvider

    kind = cfg.get("provider", "fixture")
    b = cfg.get("budget") or {}
    required = ("max_calls", "max_input_tokens", "max_output_tokens", "max_cost_usd", "input_usd_per_mtok", "output_usd_per_mtok")
    missing = [k for k in required if k not in b]
    if missing:
        raise ExperimentError(f"budget needs {missing}")
    budget = Budget(**{k: b[k] for k in required})
    if kind == "cache":
        from ..llm.provider import CacheOnlyProvider

        if not cfg.get("cache_dir"):
            raise ExperimentError("provider cache needs cache_dir")
        return BudgetedProvider(CacheOnlyProvider(root / cfg["cache_dir"]), budget), budget
    if kind == "fixture":
        inner = FixtureProvider(root / cfg["fixtures"])
    elif kind == "anthropic":
        if not allow_real:
            raise ExperimentError("provider anthropic makes paid calls; pass --allow-real-llm and set INCMAN_LLM_ENABLE=1")
        if b["input_usd_per_mtok"] <= 0 or b["output_usd_per_mtok"] <= 0 or b["max_cost_usd"] <= 0:
            raise ExperimentError("a real provider needs positive prices and a positive cost cap")
        from ..llm.real import AnthropicProvider

        inner = AnthropicProvider()
    else:
        raise ExperimentError(f"unknown provider {kind!r}")
    if cfg.get("cache_dir"):
        inner = CachingProvider(inner, root / cfg["cache_dir"])
    return BudgetedProvider(inner, budget), budget


def run_t3a_experiment(cfg: dict[str, Any], root: Path, out: Path, sample: int | None, max_minutes: float, allow_real: bool) -> dict[str, Any]:
    from ..llm.provider import BudgetExceeded
    from ..llm.responder import run_llm, system_prompt

    templates = load_all(root)
    conditions = cfg.get("conditions", list(CONDITIONS))
    reps = int(cfg.get("reps", 1))
    variants = _variants(templates, cfg.get("split", "test"), cfg.get("families"))
    if cfg.get("variant_indices") is not None:
        variants = [(t, v) for t, v in variants if v["index"] in cfg["variant_indices"]]
    provider, budget = build_provider(cfg, root, allow_real)
    work = [(t, v, c, k) for (t, v) in variants for c in conditions for k in range(reps)]
    total = len(work)
    if sample is not None:
        work = work[:sample]
    started = time.perf_counter()
    rows = []
    stopped = None
    for t, v, cond, k in work:
        if (time.perf_counter() - started) > max_minutes * 60 and rows:
            stopped = f"time cap: stopped after {len(rows)} of {len(work)} runs (over {max_minutes} minutes)"
            break
        try:
            rec = run_llm(v, cond, k, t.playbook, t.matchers, provider, model=cfg["model"], max_turns=int(cfg.get("max_turns", 40)), root=root)
        except BudgetExceeded as exc:
            stopped = f"budget: {exc}"
            break
        score = score_run(v, cond, CONDITIONS[cond]["timeline"] == "manual", rec.events, rec.trace, t.matchers, t.signal_matchers)
        score.update({"rep": k, "point": {}, "turns": rec.turns, "events": len(rec.events), "log_head": rec.events[-1].hash})
        rows.append(score)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "runs.jsonl").open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
    _, prompt_sha = system_prompt(root)
    summary = {
        "experiment": cfg["name"],
        "tier": "T3a",
        "provider": cfg.get("provider", "fixture"),
        "model": cfg["model"],
        "real_model_results": bool(provider.real),
        "system_prompt_sha256": prompt_sha,
        "runs": len(rows),
        "planned_runs": total,
        "sampled": sample is not None,
        "stopped": stopped,
        "budget": budget.report(),
        "conditions": conditions,
        "reps": reps,
        "variants": len(variants),
        "families": sorted({v["family"] for _, v in variants}),
        "points": [{"params": {}, **_summarise(rows, conditions, variants)}] if rows else [],
    }
    (out / "summary.json").write_text(_dump(summary), encoding="utf-8")
    (out / "report.md").write_text(_t2_report(cfg, summary), encoding="utf-8")
    return {"elapsed_s": time.perf_counter() - started, "runs": len(rows), "planned_runs": total, "summary": summary, "files": ["runs.jsonl", "summary.json", "report.md"], "ok": stopped is None}


# -- exceptions and custody -------------------------------------------------------
def run_exceptions_experiment(cfg: dict[str, Any], root: Path, out: Path, sample: int | None, max_minutes: float) -> dict[str, Any]:
    """``--sample N`` here means N replications per grid point (at least 2), not N work items."""
    from .scenario import generate_all

    pop = [{**x, "id": f"{v.id}/{x['id']}"} for v in generate_all(root) for x in v.exceptions]
    full_reps = int(cfg.get("reps", 50))
    reps = full_reps if sample is None else min(full_reps, max(2, sample))
    started = time.perf_counter()
    res = sweep(
        pop,
        approver_days=cfg["sweep"]["approver_days"],
        check_days=cfg["sweep"]["check_days"],
        reps=reps,
        seed=cfg.get("seed", "rq4"),
        base=ExceptionParams(**(cfg.get("params") or {})),
        sesoi=cfg.get("sesoi_reduction", 0.5),
        deadline=started + max_minutes * 60,
    )
    elapsed = time.perf_counter() - started
    for p in res["grid"]:
        p["e1_vs_e0_reduction_median"] = _r(p["e1_vs_e0_reduction_median"])
        p["e1_vs_e0_reduction_ci95"] = [_r(x) for x in p["e1_vs_e0_reduction_ci95"]] if p["e1_vs_e0_reduction_ci95"] else None
        for cond, m in p["median_by_condition"].items():
            p["median_by_condition"][cond] = {k: _r(v) for k, v in m.items()}
    res.update({"experiment": cfg["name"], "tier": "T2", "sampled": sample is not None})
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(_dump(res), encoding="utf-8")
    lines = [
        f"# {cfg['name']}: exception enforcement E0 / E1 / E2 (T2, synthetic)",
        "",
        "Mechanical T2 result inside the swept ranges only (DESIGN.md §2.1 H5, §7.1). Population: "
        f"{res['population_exceptions']} exception requests from the scenario variants; {reps} replications per grid point; 365-day window.",
        "",
        *([f"**Incomplete:** {res['stopped']}.", ""] if res["stopped"] else []),
        "| approver delay (days, median) | manual check period (days) | Overdue Exposure E0 | E1 | E2 | uncontrolled E2 | E1 reduction vs E0 (median) | 95% bootstrap CI | H5 at point |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for p in res["grid"]:
        m = p["median_by_condition"]
        ci = p["e1_vs_e0_reduction_ci95"]
        lines.append(
            f"| {p['approver_days']} | {p['check_days']} | {m['E0']['overdue_exposure_days']} | {m['E1']['overdue_exposure_days']} | {m['E2']['overdue_exposure_days']} "
            f"| {m['E2']['uncontrolled_overdue_exposure_days']} | {p['e1_vs_e0_reduction_median']} | {ci} | {'yes' if p['h5_holds_at_point'] else 'no'} |"
        )
    lines += ["", f"H5 (E1 at least {int(100 * res['sesoi_reduction'])}% below E0 at every grid point, CI lower bound): **{'holds' if res['h5_holds_everywhere'] else 'does not hold'}** in this T2 model.", ""]
    (out / "report.md").write_text("\n".join(lines), encoding="utf-8")
    n_points = len(cfg["sweep"]["approver_days"]) * len(cfg["sweep"]["check_days"])
    return {
        "elapsed_s": elapsed,
        "summary": res,
        "runs": len(res["grid"]) * reps * 3,
        "planned_runs": n_points * full_reps * 3,
        "files": ["summary.json", "report.md"],
        "ok": res["stopped"] is None,
    }


def run(config_path: Path, out: Path, *, root: Path, sample: int | None = None, max_minutes: float = 30.0, allow_real_llm: bool = False) -> dict[str, Any]:
    cfg = load_config(config_path)
    started_wall = time.time()
    if cfg["kind"] == "t2":
        result = run_t2_experiment(cfg, root, out, sample, max_minutes)
    elif cfg["kind"] == "t3a":
        result = run_t3a_experiment(cfg, root, out, sample, max_minutes, allow_real_llm)
    elif cfg["kind"] == "exceptions":
        result = run_exceptions_experiment(cfg, root, out, sample, max_minutes)
    else:
        started = time.perf_counter()
        r = run_matrix(root / cfg.get("matrix", "specs/custody/matrix.yaml"), out, seed=int(cfg.get("seed", 11)), limit=sample, deadline=started + max_minutes * 60)
        result = {
            "elapsed_s": r.pop("elapsed_s"),
            "summary": r,
            "runs": r["cells_run"],
            "planned_runs": r["cells_planned"],
            "files": ["custody-matrix.json", "custody-matrix.md"],
            "ok": r["stopped"] is None and r["matrix_agreement"] == 1.0 and r["false_alarm_rate"] == 0,
        }
    manifest = {
        "experiment": cfg["name"],
        "config": str(config_path),
        "config_sha256": hashlib.sha256(Path(config_path).read_bytes()).hexdigest(),
        "incman_version": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started_wall)),
        "elapsed_s": round(result["elapsed_s"], 2),
        "sample": sample,
        "git_commit": _git_commit(root),
        "git_dirty": _git_dirty(root),
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "manifest.json").write_text(_dump(manifest), encoding="utf-8")
    result["manifest"] = manifest
    return result


def _git_commit(root: Path) -> str | None:
    import subprocess

    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout.strip() or None if out.returncode == 0 else None


def _git_dirty(root: Path) -> bool | None:
    """True when tracked files differ from the commit (results then do not match ``git_commit`` exactly)."""
    import subprocess

    try:
        out = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=root, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return bool(out.stdout.strip()) if out.returncode == 0 else None


__all__ = ["run", "load_config", "ExperimentError", "asdict", "statistics"]
