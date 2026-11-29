"""Command line interface: ``incman <command>``. See ``incman --help``.

Exit codes: 0 OK, 1 verification FAILED (findings), 2 error (bad input,
missing file, unexpected exception). Inspection commands open stores read-only.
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
    report = verify_records(args.case, records, anchors=anchors, signer=_signer(args))
    replay_note = _replay_check(args, records, report)
    if args.json:
        print(json.dumps({**report.to_dict(), "replay": replay_note}, indent=2, sort_keys=True))
    else:
        checks = ["hash chain"] + (["H anchors"] if report.anchors_given else []) + (["HMAC"] if report.macs_checked else [])
        print(f"case {report.case_id}: {report.records} records, checked {', '.join(checks)}")
        if report.anchors_given:
            print(
                f"anchors: {report.anchors_checked} anchors given, {report.anchors_matched} matched; "
                f"{report.records_after_last_anchor} records after the last matching anchor (not covered by H)"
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
    pb = load_playbook(args.file)
    if args.action == "validate":
        critical = sum(1 for s in pb.steps if s.critical)
        print(f"OK  {pb.id} v{pb.version}: {len(pb.steps)} steps, {critical} critical, sha256 {pb.sha256}")
    else:
        for i, step in enumerate(pb.topological_order(), start=1):
            after = f" after {', '.join(step.after)}" if step.after else ""
            when = f" when {step.when.fact}={step.when.equals!r}" if step.when else ""
            print(f"{i:2d}. [{step.phase.value}] w{step.weight} {step.id}: {step.name}{after}{when}")
    return 0


def cmd_tamper(args: argparse.Namespace) -> int:
    tamper_copy(Path(args.db), Path(args.out), case_id=args.case, seq=args.seq, mode=args.mode, recompute=args.recompute)
    print(f"wrote tampered copy {args.out} ({args.mode} at seq {args.seq}, {'A1 recompute' if args.recompute else 'A0 no recompute'})")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="incman", description="Research incident-management engine (v0.1).")
    parser.add_argument("--version", action="version", version=f"incman {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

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

    p = sub.add_parser("playbook", help="validate or show a YAML playbook")
    p.add_argument("action", choices=("validate", "show"))
    p.add_argument("file")
    p.set_defaults(func=cmd_playbook)

    p = sub.add_parser(
        "tamper",
        help="write a tampered copy of a store (verifier check, K1/K2/K7/K9 x A0/A1)",
        description=(
            "Write a tampered copy for checking the verifier. K1 = --mode edit, K2 = --mode delete, "
            "K9 = --mode truncate, K7 (full rewrite) = --mode edit --seq 0 --recompute. "
            "Without --recompute the attacker is A0, with it A1. Anchors and keys are never touched."
        ),
    )
    p.add_argument("db")
    p.add_argument("--out", required=True, help="new file to write; must not exist")
    p.add_argument("--case", required=True)
    p.add_argument("--seq", type=int, required=True)
    p.add_argument("--mode", choices=("edit", "delete", "truncate"), required=True)
    p.add_argument("--recompute", action="store_true", help="recompute the chain after the change (attacker A1)")
    p.set_defaults(func=cmd_tamper)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (CliError, PlaybookError, AnchorError, TamperError, StoreError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - never let a crash look like exit 1 (FAILED)
        print(f"error: unexpected {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
