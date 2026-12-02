#!/usr/bin/env python3
"""Workspace scale benchmark (v0.3): 1,000 cases, about 100,000 events, two concurrent HTTP users.

    uv run python scripts/bench_workspace.py --dir /tmp/incman-bench --cases 1000 --out bench.json

The data is synthetic (generated alerts with .example hosts and invented
rule names); the point is to measure the engine, store, index, verifier
and web server at that size, not to evaluate detection. Each case gets
one alert import of ``--alerts`` records and the user operations a real
case has (steps, phase moves, notes, a fact, one evidence file, custody
transfer, closing for most), so events per case is about 100 with the
default 75 alerts.

Resumable: run again with the same --dir and it continues after the
cases already there. Phases: build, measure (list/view/report/verify),
http (two users in parallel against a real server on a loopback port).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

from incman import __version__
from incman.web.client import WebClient
from incman.web.server import make_server
from incman.workspace.service import Workspace

PLAYBOOK = "suspicious-host-activity"
STEPS = ["review-detections", "decide-true-positive", "scope-hosts-accounts", "isolate-host", "collect-triage-data",
         "reset-used-accounts", "remove-malicious-artifacts", "restore-host", "tune-detections", "lessons-learned"]
PHASE_AFTER = {"review-detections": "triage", "scope-hosts-accounts": "containment", "reset-used-accounts": "eradication",
               "remove-malicious-artifacts": "recovery", "restore-host": "post_incident"}
RULES = [f"Synthetic rule {i:02d}" for i in range(40)]
LEVELS = ["low", "medium", "high", "critical"]


def pct(values: list[float], p: float) -> float:
    if not values:
        return float("nan")
    s = sorted(values)
    return s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))]


def summarize(values: list[float]) -> dict[str, float]:
    return {"n": len(values), "p50_ms": round(pct(values, 50) * 1000, 2), "p95_ms": round(pct(values, 95) * 1000, 2),
            "max_ms": round(max(values) * 1000, 2) if values else float("nan"), "mean_ms": round(statistics.fmean(values) * 1000, 2) if values else float("nan")}


def make_alerts(path: Path, rng: random.Random, case_no: int, n: int) -> None:
    host = f"host{case_no:04d}.corp.example"
    base = 1_767_225_600_000 + case_no * 3_600_000
    with path.open("w") as fh:
        for i in range(n):
            fh.write(json.dumps({"@timestamp": base + i * 1000, "rule": {"name": rng.choice(RULES)}, "severity": rng.choice(LEVELS),
                                 "host": {"name": host}, "user": {"name": f"user{rng.randrange(50):02d}"}, "seq": i}) + "\n")


def build(ws: Workspace, target: int, alerts: int, log) -> dict:
    rng = random.Random(20261202)
    have = len(ws.case_ids())
    tmp = Path(tempfile.mkdtemp())
    t0 = time.perf_counter()
    import_s: list[float] = []
    op_s: list[float] = []
    for n in range(have, target):
        r = random.Random(n)
        f = tmp / f"a{n}.ndjson"
        make_alerts(f, r, n, alerts)
        t = time.perf_counter()
        res = ws.import_alerts(f, actor="resp1", playbook=PLAYBOOK, title=f"bench case {n}")
        import_s.append(time.perf_counter() - t)
        cid = res.opened[0]
        ev = tmp / f"e{n}.bin"
        ev.write_bytes(r.randbytes(2048))
        closing = n % 10 != 0  # one case in ten stays open
        for step in STEPS:
            t = time.perf_counter()
            ws.complete_step(cid, step, actor=rng.choice(["resp1", "resp2"]), note="done")
            if step == "decide-true-positive":
                ws.add_note(cid, "triage note", actor="resp1")
                ws.set_fact(cid, "severity", "high", actor="resp2")
                ws.add_observable(cid, "ipv4", f"192.0.2.{n % 250}", actor="resp1")
            if step == "collect-triage-data":
                ws.add_evidence(cid, ev, actor="resp1", description="triage package")
                ws.transfer_evidence(cid, "E002", to="lead", actor="resp1", reason="review")
            if step in PHASE_AFTER and (closing or step != "restore-host"):
                ws.move_phase(cid, PHASE_AFTER[step], actor="resp1")
            op_s.append(time.perf_counter() - t)
        if closing:
            ws.close_case(cid, actor="lead", summary="benchmark case closed")
        f.unlink()
        ev.unlink()
        if (n + 1) % 50 == 0:
            done = n + 1 - have
            rate = done / (time.perf_counter() - t0)
            log(f"build: {n + 1}/{target} cases, {rate:.1f} cases/s, eta {(target - n - 1) / rate:.0f}s")
    return {"cases_built_now": target - have, "seconds": round(time.perf_counter() - t0, 2),
            "alert_import_per_case": summarize(import_s), "step_with_followups": summarize(op_s)}


def measure(ws: Workspace) -> dict:
    out: dict = {}
    events = ws.store.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    out["cases"] = len(ws.case_ids())
    out["events"] = events
    out["db_bytes"] = (ws.root / "cases.sqlite").stat().st_size
    out["anchor_lines"] = sum(1 for _ in ws.anchor_path.open())
    ids = ws.case_ids()
    rng = random.Random(1)
    sample = rng.sample(ids, min(50, len(ids)))

    def timed(fn, reps):
        xs = []
        for i in range(reps):
            t = time.perf_counter()
            fn(i)
            xs.append(time.perf_counter() - t)
        return summarize(xs)

    out["list_open_cases"] = timed(lambda i: ws.list_cases(status="open"), 20)
    out["list_all_cases_limit_500"] = timed(lambda i: ws.list_cases(status="all"), 20)
    out["search_cases"] = timed(lambda i: ws.list_cases(status="all", query=f"case {i}"), 20)
    ws._cache.clear()
    out["view_case_cold"] = timed(lambda i: ws.view(sample[i]), len(sample))
    out["view_case_warm"] = timed(lambda i: ws.view(sample[i]), len(sample))
    from incman.report import build_report, to_html

    out["report_html"] = timed(lambda i: to_html(build_report(ws, sample[i])), 20)
    t = time.perf_counter()
    results = ws.verify_all()
    secs = time.perf_counter() - t
    out["verify_all"] = {"seconds": round(secs, 2), "events_per_s": round(events / secs), "failed": [c for c, r, _ in results if not r.ok]}
    t = time.perf_counter()
    ws.reindex()
    out["reindex_seconds"] = round(time.perf_counter() - t, 2)
    return out


def http_phase(root: Path, tokens: dict[str, str], seconds: float, log) -> dict:
    app = make_server(root, port=0, quiet=True)
    thread = threading.Thread(target=app.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{app.server_address[1]}"
    open_ids = [r["case_id"] for r in app.ws.list_cases(status="open", limit=1000)]
    results: dict[str, dict[str, list[float]]] = {}
    errors: list[str] = []

    def user(name: str, seed: int) -> None:
        c = WebClient(base)
        c.login(name, tokens[name])
        rng = random.Random(seed)
        lat: dict[str, list[float]] = {"GET /": [], "GET /cases/ID": [], "POST note": [], "GET report.html": []}
        end = time.monotonic() + seconds
        k = 0
        while time.monotonic() < end:
            cid = rng.choice(open_ids)
            for label, call in (("GET /", lambda: c.get("/")), ("GET /cases/ID", lambda: c.get(f"/cases/{cid}")),
                                ("POST note", lambda: c.post(f"/cases/{cid}/action", {"op": "note", "text": f"{name} note {k}"})),
                                ("GET report.html", lambda: c.get(f"/cases/{cid}/report.html"))):
                t = time.perf_counter()
                r = call()
                lat[label].append(time.perf_counter() - t)
                if r.status != 200 or "class=\"flash error\"" in r.text:
                    errors.append(f"{name} {label} {r.status}")
            k += 1
        results[name] = lat

    threads = [threading.Thread(target=user, args=(u, i)) for i, u in enumerate(("resp1", "resp2"))]
    t0 = time.perf_counter()
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    wall = time.perf_counter() - t0
    app.shutdown()
    app.server_close()
    app.ws.close()
    merged: dict[str, list[float]] = {}
    for lat in results.values():
        for k, v in lat.items():
            merged.setdefault(k, []).extend(v)
    total = sum(len(v) for v in merged.values())
    with Workspace(root) as ws:
        touched = ws.verify_all(check_evidence=False)
    log(f"http: {total} requests in {wall:.1f}s, errors {len(errors)}")
    return {"users": 2, "seconds": round(wall, 1), "requests": total, "requests_per_s": round(total / wall, 1),
            "errors": errors[:20], "error_count": len(errors), "latency": {k: summarize(v) for k, v in merged.items()},
            "verify_after": {"cases": len(touched), "failed": [c for c, r, _ in touched if not r.ok]}}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--dir", required=True, help="workspace directory (created, or resumed)")
    ap.add_argument("--cases", type=int, default=1000)
    ap.add_argument("--alerts", type=int, default=75, help="alerts per case (default 75 -> ~100 events per case)")
    ap.add_argument("--http-seconds", type=float, default=60)
    ap.add_argument("--out", required=True, help="JSON result file")
    ap.add_argument("--phases", default="build,measure,http")
    args = ap.parse_args()
    root = Path(args.dir)
    tokens_file = root.parent / (root.name + ".tokens.json")

    def log(msg: str) -> None:
        print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)

    if not (root / "incman-workspace.json").exists():
        ws, lead = Workspace.init(root, name="bench", lead_id="lead", lead_name="Lead")
        tokens = {"lead": lead}
        for u in ("resp1", "resp2"):
            tokens[u] = ws.add_user(u, name=u, role="responder", actor="lead")
        ws.close()
        fd = os.open(tokens_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(tokens, fh)
        log(f"created {root}")
    tokens = json.loads(tokens_file.read_text())
    result = json.loads(Path(args.out).read_text()) if Path(args.out).exists() else {}
    result.update({"incman": __version__, "python": platform.python_version(), "platform": platform.platform(),
                   "machine": platform.machine(), "cpus": os.cpu_count(), "alerts_per_case": args.alerts})
    phases = args.phases.split(",")
    with Workspace(root) as ws:
        if "build" in phases:
            result["build"] = build(ws, args.cases, args.alerts, log)
            Path(args.out).write_text(json.dumps(result, indent=2))
        if "measure" in phases:
            result["measure"] = measure(ws)
            log(f"measure: {result['measure']['cases']} cases, {result['measure']['events']} events")
            Path(args.out).write_text(json.dumps(result, indent=2))
    if "http" in phases:
        result["http"] = http_phase(root, tokens, args.http_seconds, log)
    Path(args.out).write_text(json.dumps(result, indent=2) + "\n")
    log(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
