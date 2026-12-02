#!/usr/bin/env python3
"""Real-use end-to-end check over HTTP (v0.3). No browser; two users.

    uv run python scripts/realuse/http_e2e.py --incman "$(which incman)" \
        --cache "${TMPDIR:-/tmp}/incman-realuse" --work /tmp/incman-e2e

Needs the outputs of fetch.sh and detect.sh in CACHE. Steps:

 1. ``incman init`` a workspace and ``incman user add`` a responder (installed CLI).
 2. Start ``incman serve`` on a free loopback port (installed CLI, real HTTP server).
 3. The responder uploads Chainsaw's Sigma detections over HTTP, one case per host.
 4. On the case with the most alerts, the two users work the playbook over HTTP at the
    same time: steps with owners, a skip request approved by the lead, phase moves
    through the soft gate, the source EVTX file as evidence, a custody transfer,
    a back-dated note, facts; the lead closes the case.
 5. Reports (HTML, Markdown, JSON) and the verification page are fetched over HTTP.
 6. Hayabusa detections are imported with the CLI into a second case.
 7. The server is stopped; the case is exported and checked by the bundle's own
    standard-library verifier (separate interpreter, ``-I``) and by
    ``incman verify-bundle``; a tampered copy must FAIL; ``incman ws verify``
    checks every case.

Writes ``summary.json``, the reports and a transcript to ``--work/out``. Exit 0 only
when every check passed.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from incman.web.client import WebClient

FLASH = re.compile(r'class="flash ([a-z]+)">([^<]*)')
TOKEN = re.compile(r"incman_[A-Za-z0-9_-]{20,}")  # web tokens never go into the transcript


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Run:
    def __init__(self, out: Path, incman: str, ws: Path) -> None:
        self.out, self.incman, self.ws = out, incman, ws
        self.log: list[dict] = []
        self.failures: list[str] = []
        self.lock = threading.Lock()

    def note(self, step: str, ok: bool, **info) -> None:
        with self.lock:
            self.log.append({"step": step, "ok": ok, **info})
            mark = "ok  " if ok else "FAIL"
            print(f"{mark} {step} {json.dumps(info, ensure_ascii=False)[:300]}", flush=True)
            if not ok:
                self.failures.append(step)

    def cli(self, *args: str, check_rc: int | None = 0, label: str | None = None) -> subprocess.CompletedProcess:
        t = time.perf_counter()
        p = subprocess.run([self.incman, *args, "--ws", str(self.ws)] if args[0] not in ("init", "verify-bundle", "restore") else [self.incman, *args],
                           capture_output=True, text=True, check=False)
        secs = round(time.perf_counter() - t, 3)
        ok = check_rc is None or p.returncode == check_rc
        self.note(label or "cli " + " ".join(args[:2]), ok, rc=p.returncode, seconds=secs,
                  stdout=[TOKEN.sub("incman_<redacted>", x) for x in p.stdout.strip().splitlines()[-3:]],
                  stderr=p.stderr.strip().splitlines()[-2:])
        return p

    def http(self, label: str, resp, expect_flash: str | None = "ok") -> None:
        flashes = FLASH.findall(resp.text)
        ok = resp.status == 200 and (expect_flash is None or any(k == expect_flash for k, _ in flashes))
        self.note(label, ok, status=resp.status, ms=round(resp.seconds * 1000, 1), flash=[m for _, m in flashes][:2])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--incman", default="incman", help="incman executable (the installed CLI)")
    ap.add_argument("--cache", required=True, help="directory prepared by fetch.sh and detect.sh")
    ap.add_argument("--work", required=True, help="new working directory")
    args = ap.parse_args()
    cache, work = Path(args.cache), Path(args.work)
    if work.exists():
        print(f"{work} exists; choose a new directory", file=sys.stderr)
        return 2
    out = work / "out"
    out.mkdir(parents=True)
    ws = work / "ws"
    run = Run(out, args.incman, ws)
    evtx_root = cache / "evtx" / "EVTX-ATTACK-SAMPLES-4ceed2f4706daf601c212a8f91c113dd85349a2c"
    chainsaw_out, hayabusa_out = cache / "out" / "chainsaw.jsonl", cache / "out" / "hayabusa.jsonl"
    started = time.perf_counter()

    p = run.cli("init", str(ws), "--user", "lead", "--name", "Lead", "--workspace-name", "real-use-check")
    lead_token = re.search(r"(incman_[A-Za-z0-9_-]+)", p.stdout).group(1)
    p = run.cli("user", "add", "resp", "--role", "responder", "--name", "Responder", "--as", "lead")
    resp_token = re.search(r"(incman_[A-Za-z0-9_-]+)", p.stdout).group(1)
    version = subprocess.run([args.incman, "--version"], capture_output=True, text=True, check=True).stdout.strip()

    port = free_port()
    server = subprocess.Popen([args.incman, "serve", "--ws", str(ws), "--port", str(port)], stdout=subprocess.PIPE,
                              stderr=open(out / "server.log", "w"), text=True)
    ready = server.stdout.readline().strip()
    run.note("server started", "web UI" in ready, line=ready)
    base = f"http://127.0.0.1:{port}"
    try:
        lead, resp = WebClient(base), WebClient(base)
        run.http("lead logs in", lead.login("lead", lead_token), expect_flash=None)
        run.http("responder logs in", resp.login("resp", resp_token), expect_flash=None)

        data = chainsaw_out.read_bytes()
        r = resp.post_file("/import", {"group_by": "host", "playbook": "suspicious-host-activity", "min_level": "high"},
                           "file", "chainsaw.jsonl", data)
        run.http("import Chainsaw Sigma detections over HTTP (one case per host, level >= high)", r)
        listing = json.loads(run.cli("case", "list", "--json", "--as", "lead", "--limit", "1000", label="list cases (CLI, server running)").stdout)
        case = max(listing, key=lambda c: c["alerts"])
        cid = case["case_id"]
        run.note("chosen case", True, case_id=cid, title=case["title"], alerts=case["alerts"], cases=len(listing),
                 alerts_total=sum(c["alerts"] for c in listing))
        act = f"/cases/{cid}/action"
        page = resp.get(f"/cases/{cid}")
        files = sorted(set(re.findall(r"file=([^ <]+\.evtx)", page.text)))
        source = next((p for p in evtx_root.rglob("*.evtx") if p.name in files), None)

        # the lead writes notes while the responder works the steps: two users at once
        def lead_notes() -> None:
            for i in range(10):
                r = lead.post(act, {"op": "note", "text": f"lead: status update {i}"})
                run.http(f"lead note {i} (concurrent)", r, expect_flash=None)

        t = threading.Thread(target=lead_notes)
        t.start()
        steps = [("review-detections", None), ("decide-true-positive", "triage"), ("scope-hosts-accounts", None)]
        run.http("assign decide-true-positive to resp", lead.post(act, {"op": "step_assign", "step": "decide-true-positive", "assignee": "resp"}), expect_flash=None)
        run.http("step review-detections", resp.post(act, {"op": "step_done", "step": "review-detections", "note": "Sigma hits reviewed against the EVTX"}))
        run.http("move to triage", resp.post(act, {"op": "phase", "target": "triage"}))
        run.http("soft gate stops containment", resp.post(act, {"op": "phase", "target": "containment"}), expect_flash="error")
        run.http("step decide-true-positive", resp.post(act, {"op": "step_done", "step": "decide-true-positive", "note": "true positive: sample attack log"}))
        run.http("step scope-hosts-accounts", resp.post(act, {"op": "step_done", "step": "scope-hosts-accounts", "note": f"host {case['title']}"}))
        run.http("move to containment", resp.post(act, {"op": "phase", "target": "containment"}))
        if source is not None:
            r = resp.post_file(act, {"op": "evidence_add", "description": "source EVTX the detections came from"}, "file", source.name, source.read_bytes())
            run.http(f"register source EVTX as evidence ({source.name})", r)
            run.http("custody transfer to lead", resp.post(act, {"op": "evidence_transfer", "evidence_id": "E002", "to": "lead", "reason": "review"}), expect_flash=None)
        run.http("back-dated note", resp.post(act, {"op": "note", "text": "user reported slowness before the alerts", "at": "2019-03-19T23:00:00"}), expect_flash=None)
        run.http("fact severity", resp.post(act, {"op": "fact", "name": "severity", "value": "critical"}), expect_flash=None)
        run.http("observable", resp.post(act, {"op": "observable", "kind": "host", "value": case["title"].split(" (")[0]}), expect_flash=None)
        for s in ("isolate-host", "collect-triage-data"):
            run.http(f"step {s}", resp.post(act, {"op": "step_done", "step": s, "note": "done"}))
        run.http("skip request reset-used-accounts", resp.post(act, {"op": "skip_request", "step": "reset-used-accounts", "reason": "sample host, no live accounts"}))
        run.http("responder cannot approve", resp.post(act, {"op": "skip_approve", "step": "reset-used-accounts"}), expect_flash="error")
        lead.get(f"/cases/{cid}")
        run.http("lead approves skip", lead.post(act, {"op": "skip_approve", "step": "reset-used-accounts"}), expect_flash=None)
        for target, todo in (("eradication", []), ("recovery", ["remove-malicious-artifacts"]), ("post_incident", ["restore-host"])):
            for s in todo:
                run.http(f"step {s}", resp.post(act, {"op": "step_done", "step": s, "note": "done"}))
            run.http(f"move to {target}", resp.post(act, {"op": "phase", "target": target}))
        for s in ("tune-detections", "lessons-learned"):
            run.http(f"step {s}", resp.post(act, {"op": "step_done", "step": s, "note": "done"}))
        t.join()
        run.http("lead closes the case", lead.post(act, {"op": "close", "summary": "Sigma detections on a public attack sample; handled end to end"}))

        for fmt in ("html", "md", "json"):
            r = lead.get(f"/cases/{cid}/report.{fmt}")
            (out / f"report.{fmt}").write_bytes(r.body)
            run.note(f"report.{fmt} over HTTP", r.status == 200 and len(r.body) > 1000, bytes=len(r.body), ms=round(r.seconds * 1000, 1))
        report = json.loads((out / "report.json").read_text())
        run.note("report: closed, no open critical step, verification OK", report["case"]["status"] == "closed" and not report["open_critical"]
                 and report["verification"]["ok"], verification=report["verification"]["replay"], anchors=report["verification"]["anchors_checked"],
                 events=report["case"]["events"])
        v = lead.get(f"/cases/{cid}/verify")
        run.note("verify page", "Verification OK" in v.text, ms=round(v.seconds * 1000, 1))
        p = run.cli("alert", "import", str(hayabusa_out), "--playbook", "suspicious-host-activity", "--title", "Hayabusa detections",
                    "--min-level", "high", "--as", "resp", "--json", label="import Hayabusa detections (CLI, server running)")
        hb = json.loads(p.stdout)
        run.note("hayabusa import counts", hb["imported"] > 0 and hb["rejected"] == 0, records=hb["records"], imported=hb["imported"],
                 filtered=hb["filtered"], seconds=hb["seconds"], formats=hb["formats"])
        for other in ("hayabusa.csv", "hayabusa.json"):
            p = run.cli("alert", "import", str(cache / "out" / other), "--dry-run", "--as", "resp", "--json", label=f"parse {other} (dry run)")
            d = json.loads(p.stdout)
            run.note(f"{other}: every record read", d["rejected"] == 0 and d["records"] == hb["records"] and d["formats"] == {"hayabusa": hb["records"]},
                     records=d["records"], rejected=d["rejected"], formats=d["formats"])
    finally:
        server.terminate()
        server.wait(timeout=10)
    run.note("server stopped", server.returncode is not None, rc=server.returncode)

    bundle = work / "bundle"
    run.cli("export", cid, "--out", str(bundle), "--as", "lead")
    key = ws / "keys" / "mac.key"
    p = subprocess.run([sys.executable, "-I", str(bundle / "verify_bundle.py"), str(bundle), "--mac-key-file", str(key)], capture_output=True, text=True, check=False)
    run.note("standalone verify_bundle.py (separate interpreter, -I)", p.returncode == 0, rc=p.returncode, stdout=p.stdout.strip().splitlines())
    run.cli("verify-bundle", str(bundle), "--mac-key-file", str(key), label="incman verify-bundle (with replay)")
    bad = work / "bundle-tampered"
    shutil.copytree(bundle, bad)
    lines = (bad / "records.jsonl").read_text().splitlines()
    rec = json.loads(lines[5])
    rec["body"] = rec["body"].replace("resp", "rest")
    lines[5] = json.dumps(rec)
    (bad / "records.jsonl").write_text("\n".join(lines) + "\n")
    p = subprocess.run([sys.executable, "-I", str(bad / "verify_bundle.py"), str(bad)], capture_output=True, text=True, check=False)
    run.note("tampered bundle FAILS", p.returncode == 1, rc=p.returncode, stdout=p.stdout.strip().splitlines()[:4])
    run.cli("ws", "verify", "--as", "lead", label="incman ws verify (every case)")

    summary = {"incman": version, "case_id": cid, "seconds": round(time.perf_counter() - started, 1), "checks": len(run.log),
               "failed": run.failures, "chainsaw_lines": sum(1 for _ in chainsaw_out.open()), "hayabusa_lines": sum(1 for _ in hayabusa_out.open()),
               "log": run.log}
    (out / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    print(f"\n{len(run.log)} checks, {len(run.failures)} failed, {summary['seconds']}s; wrote {out}")
    return 0 if not run.failures else 1


if __name__ == "__main__":
    sys.exit(main())
