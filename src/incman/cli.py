"""Command line interface: ``incman <command>``. See ``incman --help``.

Exit codes: 0 OK, 1 verification FAILED (findings), 2 error (bad input,
missing file, unexpected exception), 3 refused (gate, role, engine rule; v0.3).
Inspection commands open stores read-only. Workspace commands live in cli_ws.py.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core.anchor import AnchorError, HmacSigner, load_key, read_anchors
from .core.store import EventStore, StoreError, export_jsonl
from .core.tamper import TamperError, tamper_copy
from .case.state import ReplayError, replay
from .core.event import Event
from .core.verify import Finding, verify_records
from .playbook.model import PlaybookError, load_playbook
from .timeline.projection import project, summary, to_json_bytes, to_markdown


def _signer(args: argparse.Namespace) -> HmacSigner | None:
    key = load_key(args.mac_key_file)
    return None if key is None else HmacSigner(key)


class CliError(RuntimeError):
    pass


def _open_existing(path: str) -> EventStore:
    return EventStore(path, readonly=True)


def cmd_demo(args: argparse.Namespace) -> int:
    from .demo import run_demo

    # Same key sources as verify: --mac-key-file, else $INCMAN_MAC_KEY, else a new random key (IMPL-REVIEW I-m5).
    key = load_key(args.mac_key_file)
    source = "--mac-key-file" if args.mac_key_file else ("$INCMAN_MAC_KEY" if key is not None else "new random key in OUT/verifier.key")
    result = run_demo(Path(args.out), seed=args.seed, gate=args.gate, anchor_interval=args.anchor_interval, key=key, force=args.force)
    s = result.summary
    print(f"case {s['case_id']}  gate={s['gate']}  seed={s['seed']}")
    print(f"events: {s['events']}  head: {s['head_hash'][:16]}...")
    print(f"gate warnings: {s['gate_warnings']}  gate blocks: {s['gate_blocks']}  regressions: {s['phase_regressions']}")
    print(f"open applicable steps at close: {', '.join(s['open_applicable_steps']) or 'none'}")
    print(f"verify: {'OK' if result.report.ok else 'FAILED'} ({result.report.anchors_checked} anchors, HMAC checked; key from {source})")
    print(f"replay: {'OK' if s['replay_violations'] == 0 else str(s['replay_violations']) + ' violation(s)'}")
    print(f"wrote: {', '.join(sorted(p.name for p in result.out.iterdir()))} in {result.out}")
    return 0 if result.report.ok and s["replay_violations"] == 0 else 1


def cmd_verify(args: argparse.Namespace) -> int:
    with _open_existing(args.db) as store:
        records = store.raw_records(args.case)
    anchors = read_anchors(args.anchors, args.case) if args.anchors else None
    if not records and not anchors:
        raise CliError(f"case {args.case!r} not found in {args.db}")
    evidence = None
    if args.evidence_dir:
        from .evidence.store import EvidenceStore

        if not Path(args.evidence_dir).is_dir():
            raise CliError(f"evidence directory {args.evidence_dir} not found")
        evidence = EvidenceStore(args.evidence_dir)
    report = verify_records(args.case, records, anchors=anchors, signer=_signer(args), evidence=evidence)
    replay_note = _replay_check(args, records, report)
    if args.json:
        print(json.dumps({**report.to_dict(), "replay": replay_note}, indent=2, sort_keys=True))
    else:
        checks = ["hash chain"] + (["H anchors"] if report.anchors_given else []) + (["HMAC"] if report.macs_checked else [])
        checks += ["evidence bytes"] if args.evidence_dir else []
        print(f"case {report.case_id}: {report.records} records, checked {', '.join(checks)}")
        if report.anchors_given:
            # Review V-m14: only call the tail uncovered when no anchor in it disagreed.
            tail = "no anchor covers them" if report.anchors_matched == report.anchors_checked else "later anchors disagree"
            print(
                f"anchors: {report.anchors_checked} anchors given, {report.anchors_matched} matched; "
                f"{report.records_after_last_anchor} records after the last matching anchor ({tail})"
            )
        print(replay_note)
        if report.ok:
            print(f"OK  head seq {report.head_seq} hash {report.head_hash}")
        else:
            where = f"first bad seq {report.first_bad_seq}" if report.first_bad_seq is not None else "no record-level finding"
            if report.suspect_range:
                lo, hi = report.suspect_range
                where += f"; anchors place the change in seq {lo}..{hi}"
            print(f"FAILED  {len(report.findings)} finding(s), {where}")
            for f in report.findings:
                print(f"  seq {f.seq}: {f.code}: {f.detail}")
    return 0 if report.ok else 1


def _replay_check(args: argparse.Namespace, records: list, report) -> str:
    """Replay the case strictly and add violations to the report (IMPL-REVIEW I-M5)."""
    if not records:
        return "replay skipped: no records"
    if any(f.code in ("malformed", "not_canonical") for f in report.findings):
        return "replay skipped: malformed records"
    events = [Event.from_body(json.loads(r.body), r.hash, r.mac) for r in records]
    opened = next((e for e in events if e.type == "case_opened"), None)
    recorded = opened.payload.get("playbook_sha256") if opened else None
    playbook = load_playbook(args.playbook) if args.playbook else None
    if recorded and playbook is None:
        return f"replay skipped: case uses playbook {opened.payload.get('playbook_id')}; pass --playbook to check gates"
    try:
        state = replay(args.case, events, playbook)
    except ReplayError as exc:
        raise CliError(f"replay: {exc}") from exc
    for seq, code in state.violations:
        report.findings.append(Finding(f"replay:{code}", seq, "engine rule broken in the recorded log"))
    report.findings.sort(key=lambda f: (f.seq if f.seq is not None else -1, f.code))
    if state.violations:
        return f"replay: {len(state.violations)} violation(s) ({', '.join(sorted({c for _, c in state.violations}))})"
    return "replay: OK (no engine rule broken)"


def cmd_timeline(args: argparse.Namespace) -> int:
    with _open_existing(args.db) as store:
        events = store.events(args.case)
    if not events:
        raise CliError(f"case {args.case!r} not found in {args.db}")
    entries = project(events)
    if args.summary:
        entries = summary(entries)
    if args.format == "json":
        sys.stdout.buffer.write(to_json_bytes(entries))
    else:
        sys.stdout.write(to_markdown(entries, title=f"Timeline: {args.case}"))
    return 0


def cmd_export_log(args: argparse.Namespace) -> int:
    with _open_existing(args.db) as store:
        events = store.events(args.case)
    if not events:
        raise CliError(f"case {args.case!r} not found in {args.db}")
    sys.stdout.buffer.write(export_jsonl(events))
    return 0


def cmd_playbook(args: argparse.Namespace) -> int:
    if args.action == "list":
        from .workspace.config import ConfigError, find_root
        from .workspace.service import Workspace, bundled_playbook_dir

        try:
            ws = Workspace(find_root(args.ws))
        except ConfigError:
            found = {p.stem: p for p in sorted(bundled_playbook_dir().glob("*.yaml"))}
            source = "bundled"
        else:
            with ws:
                found = ws.playbook_files()
            source = f"workspace {ws.root} (and bundled)"
        print(f"playbooks ({source}):")
        for pid, path in sorted(found.items()):
            pb = load_playbook(path)
            print(f"  {pb.id:<30} v{pb.version:<5} {len(pb.steps):>2} steps  {pb.name}")
        return 0
    if not args.file:
        raise CliError(f"playbook {args.action} needs a file or a bundled playbook id")
    path = Path(args.file)
    if not path.exists() and not args.file.endswith((".yaml", ".yml")):
        from .workspace.service import bundled_playbook_dir

        path = bundled_playbook_dir() / f"{args.file}.yaml"
    pb = load_playbook(path)
    if args.action == "validate":
        critical = sum(1 for s in pb.steps if s.critical)
        print(f"OK  {pb.id} v{pb.version}: {len(pb.steps)} steps, {critical} critical, sha256 {pb.sha256}")
    else:
        for i, step in enumerate(pb.topological_order(), start=1):
            after = f" after {', '.join(step.after)}" if step.after else ""
            when = f" when {step.when.fact}={step.when.equals!r}" if step.when else ""
            print(f"{i:2d}. [{step.phase.value}] w{step.weight} {step.id}: {step.name}{after}{when}")
            for line in step.guidance:
                print(f"      - {line}")
    return 0


def cmd_tamper(args: argparse.Namespace) -> int:
    a2 = args.attacker == "A2"
    recompute = args.recompute or args.attacker in ("A1", "A2")
    signer = _signer(args) if args.mode == "timeshift" else None
    tamper_copy(
        Path(args.db),
        Path(args.out),
        case_id=args.case,
        seq=args.seq,
        mode=args.mode,
        recompute=recompute,
        anchors_in=Path(args.anchors_in) if args.anchors_in else None,
        anchors_out=Path(args.anchors_out) if args.anchors_out else None,
        rewrite_anchors=a2,
        evidence_dir=Path(args.evidence_dir) if args.evidence_dir else None,
        signer=signer,
        shift_ms=args.shift_ms,
    )
    who = "A2 recompute + anchors" if a2 else ("A1 recompute" if recompute else "A0 no recompute")
    print(f"wrote tampered copy {args.out} ({args.mode} at seq {args.seq}, {who})")
    return 0


def cmd_custody_matrix(args: argparse.Namespace) -> int:
    from .sim.custody import run_matrix

    result = run_matrix(Path(args.matrix), Path(args.out), seed=args.seed)
    loc = result["localization"]
    print(f"custody matrix: {result['cells_run']} sub-cells, agreement {result['matrix_agreement']}, false alarm rate {result['false_alarm_rate']}")
    print(f"localization: {loc['exact']} exact, {loc['range_contains']} by anchor range, of {loc['detected_with_record_truth']} detected cells with a record truth")
    for d in result["disagreements"]:
        print(f"  DISAGREE {d['k']} {d['column']} {d['case']}: expected {d['expected']}, detected={d['detected']} {d['codes']}")
    print(f"wrote {args.out}/custody-matrix.json and custody-matrix.md in {result['elapsed_s']} s")
    return 0 if result["matrix_agreement"] == 1.0 and result["false_alarm_rate"] == 0 else 1


def cmd_experiment(args: argparse.Namespace) -> int:
    from .sim.experiment import run

    root = Path(args.root)
    result = run(Path(args.config), Path(args.out), root=root, sample=args.sample, max_minutes=args.max_minutes, allow_real_llm=args.allow_real_llm)
    m = result["manifest"]
    summary = result["summary"]
    print(f"experiment {m['experiment']}: done in {m['elapsed_s']} s (python {m['python']})")
    print(f"runs: {result['runs']} of {result['planned_runs']} planned")
    budget = summary.get("budget")
    if budget:
        print(f"llm: provider {summary['provider']}, model {summary['model']}, real model results: {summary['real_model_results']}")
        print(f"llm calls {budget['calls']}, tokens in/out {budget['input_tokens']}/{budget['output_tokens']}, cost at configured prices ${budget['cost_usd_at_configured_prices']}")
    if "matrix_agreement" in summary:
        print(f"custody matrix agreement {summary['matrix_agreement']}, false alarm rate {summary['false_alarm_rate']}")
        for d in summary["disagreements"]:
            print(f"  DISAGREE {d['k']} {d['column']} {d['case']}: expected {d['expected']}, detected={d['detected']}")
    if summary.get("stopped"):
        print(f"stopped: {summary['stopped']}")
    if args.sample is not None and result["runs"]:
        est = result["elapsed_s"] / result["runs"] * result["planned_runs"]
        print(f"estimated full run: {est:.0f} s ({est / 60:.1f} min)")
    print(f"wrote {', '.join(result['files'] + ['manifest.json'])} in {args.out}")
    return 0 if result["ok"] else 1


def cmd_scenario(args: argparse.Namespace) -> int:
    from .sim.scenario import generate_all, split_listing

    variants = generate_all(Path(args.root), Path(args.out))
    for split in ("dev", "test"):
        listing = split_listing(variants, split)
        committed = Path(args.root) / "specs" / "splits" / f"{split}.txt"
        if args.write_splits:
            committed.write_text(listing, encoding="utf-8")
        same = committed.exists() and committed.read_text(encoding="utf-8") == listing
        print(f"{split}: {sum(v.split == split for v in variants)} variants; matches specs/splits/{split}.txt: {'yes' if same else 'NO'}")
    print(f"wrote {len(variants)} variant files under {args.out}")
    return 0


def cmd_render(args: argparse.Namespace) -> int:
    from .playbook.render import render

    print(render(load_playbook(args.file), args.format), end="")
    return 0


def cmd_tabletop(args: argparse.Namespace) -> int:
    from .human.tabletop import run_session

    result = run_session(
        Path(args.root),
        family=args.family,
        variant_index=args.variant,
        condition=args.condition,
        participant=args.participant,
        consent_recorded=args.consent_recorded,
        out=Path(args.out),
    )
    s = result["score"]
    print(f"session saved in {args.out}: ended by {result['session']['ended_by']}, {result['session']['turns']} commands")
    print(f"omission rate {s['omission_rate']:.2f}, critical omission run {s['critical_omission_run']}, timeline recall {s['timeline']['recall']}")
    return 0


def cmd_quality(args: argparse.Namespace) -> int:
    import csv

    import yaml

    from .scoring import quality

    if args.action == "agreement":
        a, b = (yaml.safe_load(Path(f).read_text(encoding="utf-8")) for f in args.files)
        a, b = a.get("truth", a), b.get("truth", b)
        print(json.dumps(quality.truth_agreement(a, b), indent=2, sort_keys=True))
    elif args.action == "sheet":
        from .core.store import EventStore  # noqa: F401  (events come from JSON Lines)
        from .scoring.matchers import match_steps
        from .sim.scenario import load_all

        templates = {t.family: t for t in load_all(Path(args.root))}
        items = []
        for d in args.files:
            meta = json.loads((Path(d) / "session.json").read_text(encoding="utf-8"))
            t = templates[meta["family"]]
            for line in (Path(d) / "events.jsonl").read_text(encoding="utf-8").splitlines():
                body = json.loads(line)
                if body["type"] == "action_recorded":
                    text = body["payload"]["text"]
                    items.append({"condition": meta["condition"], "family": meta["family"], "text": text, "matcher_steps": match_steps(text, t.matchers)})
        Path(args.out).write_text(quality.judging_sheet(items), encoding="utf-8")
        print(f"wrote {len(items)} items to {args.out}; two judges fill judge_1 and judge_2 independently (docs/human-study/judging-guide.md)")
    else:
        with Path(args.files[0]).open(encoding="utf-8") as fh:
            rows = list(csv.DictReader(fh))
        print(json.dumps(quality.matcher_accuracy(rows), indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="incman",
        description="Local incident case manager with a hash-chained log (v0.3), plus the research experiments of v0.1-v0.2.",
        epilog="Exit codes: 0 OK, 1 check FAILED, 2 error, 3 refused (gate, role or engine rule). Start with: incman init DIR --user NAME",
    )
    parser.add_argument("--version", action="version", version=f"incman {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    from .cli_ws import register

    register(sub)

    key_help = "hex HMAC key file for anchor M (default: $INCMAN_MAC_KEY if set)"

    p = sub.add_parser("demo", help="run the scripted sample case")
    p.add_argument("--out", default="out/demo", help="output directory (default: out/demo)")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--gate", choices=("none", "soft", "hard"), default="soft")
    p.add_argument("--anchor-interval", type=int, default=8, help="H anchor every m events (default: 8)")
    p.add_argument("--mac-key-file", help="hex key file (default: $INCMAN_MAC_KEY if set, else a random key written to OUT/verifier.key)")
    p.add_argument("--force", action="store_true", help="replace earlier demo output in OUT")
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("verify", help="verify a case's hash chain and optional anchors")
    p.add_argument("db")
    p.add_argument("--case", required=True)
    p.add_argument("--anchors", help="H anchor file (JSON Lines)")
    p.add_argument("--mac-key-file", help=key_help)
    p.add_argument("--playbook", help="playbook YAML the case was opened with; enables the strict replay check")
    p.add_argument("--evidence-dir", help="content-addressed evidence directory; checks registered bytes against logged hashes")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("timeline", help="print the automatic timeline")
    p.add_argument("db")
    p.add_argument("--case", required=True)
    p.add_argument("--summary", action="store_true", help="summary timeline only")
    p.add_argument("--format", choices=("md", "json"), default="md")
    p.set_defaults(func=cmd_timeline)

    p = sub.add_parser("export-log", help="write the case log as canonical JSON Lines")
    p.add_argument("db")
    p.add_argument("--case", required=True)
    p.set_defaults(func=cmd_export_log)

    p = sub.add_parser("playbook", help="list playbooks, or validate or show one (file or bundled id)")
    p.add_argument("action", choices=("list", "validate", "show"))
    p.add_argument("file", nargs="?")
    p.add_argument("--ws", help="workspace for list (default: $INCMAN_WORKSPACE or the current directory's)")
    p.set_defaults(func=cmd_playbook)

    p = sub.add_parser(
        "tamper",
        help="write a tampered copy of a store (verifier check, K1-K5, K7-K9 x A0-A2)",
        description=(
            "Write a tampered copy for checking the verifier (DESIGN.md §5.5). K1 = edit, K2 = delete, K3 = reorder, "
            "K4 = insert, K5 = evidence (needs --evidence-dir), K7 = edit --seq 0 --attacker A1, K8 = timeshift "
            "(writer forgery: needs --shift-ms, re-signs with --mac-key-file, rewrites anchor hashes), K9 = truncate. "
            "A0 = no recomputation, A1 = chain recomputed, A2 = A1 + anchor file rewritten (--anchors-in/--anchors-out). "
            "Inputs are never modified, except that K5 changes files in --evidence-dir (use a copy)."
        ),
    )
    p.add_argument("db")
    p.add_argument("--out", required=True, help="new file to write; must not exist")
    p.add_argument("--case", required=True)
    p.add_argument("--seq", type=int, required=True)
    p.add_argument("--mode", choices=("edit", "delete", "reorder", "insert", "evidence", "timeshift", "truncate"), required=True)
    p.add_argument("--attacker", choices=("A0", "A1", "A2"), default="A0")
    p.add_argument("--recompute", action="store_true", help="same as --attacker A1 (kept from v0.1)")
    p.add_argument("--anchors-in", help="anchor file to copy (A2, timeshift)")
    p.add_argument("--anchors-out", help="new anchor file to write (A2, timeshift)")
    p.add_argument("--evidence-dir", help="evidence directory (mode evidence changes files in it)")
    p.add_argument("--shift-ms", type=int, default=0, help="time shift for mode timeshift")
    p.add_argument("--mac-key-file", help=key_help + "; used by timeshift to re-sign as the writer")
    p.set_defaults(func=cmd_tamper)

    p = sub.add_parser("experiment", help="run an experiment config (T2 responder, RQ4 exceptions, RQ3 custody)")
    p.add_argument("action", choices=("run",))
    p.add_argument("config")
    p.add_argument("--out", required=True)
    p.add_argument("--root", default=".", help="repository root holding specs/ (default: .)")
    p.add_argument("--sample", type=int, help="run only the first N work items and estimate the full run time")
    p.add_argument("--max-minutes", type=float, default=30.0, help="stop if the run takes longer (default: 30)")
    p.add_argument("--allow-real-llm", action="store_true", help="permit provider: anthropic (also needs INCMAN_LLM_ENABLE=1 and the budget caps)")
    p.set_defaults(func=cmd_experiment)

    p = sub.add_parser("scenario", help="generate the public scenario variants")
    p.add_argument("action", choices=("generate",))
    p.add_argument("--out", default="data/scenarios")
    p.add_argument("--root", default=".")
    p.add_argument("--write-splits", action="store_true", help="rewrite specs/splits/{dev,test}.txt")
    p.set_defaults(func=cmd_scenario)

    p = sub.add_parser("render", help="render a playbook as narrative (B0), checklist (B1/C2) or structured (C1/C3)")
    p.add_argument("file")
    p.add_argument("--format", choices=("narrative", "checklist", "structured"), required=True)
    p.set_defaults(func=cmd_render)

    p = sub.add_parser("tabletop", help="T3b collection tool: one interactive session for a consenting participant")
    p.add_argument("--family", required=True)
    p.add_argument("--variant", type=int, required=True)
    p.add_argument("--condition", required=True, choices=sorted(("B0", "B1", "C1-soft", "C1-hard", "C2", "C3-soft")))
    p.add_argument("--participant", required=True, help="pseudonymous code such as P01 (never a name)")
    p.add_argument("--consent-recorded", action="store_true", help="confirm consent was recorded on the form beforehand")
    p.add_argument("--out", required=True)
    p.add_argument("--root", default=".")
    p.set_defaults(func=cmd_tabletop)

    p = sub.add_parser("quality", help="truth agreement and matcher judging tools (need people; see docs/human-study)")
    p.add_argument("action", choices=("agreement", "sheet", "matcher-accuracy"))
    p.add_argument("files", nargs="+", help="agreement: two truth YAML files; sheet: session dirs; matcher-accuracy: a filled sheet CSV")
    p.add_argument("--out", default="judging-sheet.csv")
    p.add_argument("--root", default=".")
    p.set_defaults(func=cmd_quality)

    p = sub.add_parser("custody-matrix", help="RQ3: run every cell of the expected detection matrix on synthetic logs")
    p.add_argument("--matrix", default="specs/custody/matrix.yaml")
    p.add_argument("--out", default="results/custody")
    p.add_argument("--seed", type=int, default=11)
    p.set_defaults(func=cmd_custody_matrix)
    return parser


def main(argv: list[str] | None = None) -> int:
    from .case.engine import CaseError
    from .workspace.config import ConfigError
    from .workspace.service import GateRefused, PermissionDenied

    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (GateRefused, PermissionDenied, CaseError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 3
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("interrupted", file=sys.stderr)
        return 2
    except (CliError, PlaybookError, AnchorError, TamperError, StoreError, OSError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - never let a crash look like exit 1 (FAILED)
        print(f"error: unexpected {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
