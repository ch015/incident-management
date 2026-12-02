"""Workspace commands of the CLI (v0.3). Registered by ``cli.build_parser``.

Exit codes (all incman commands): 0 OK; 1 a check FAILED (verification
findings, or some alert records rejected); 2 error (bad input, missing file
or case); 3 refused (a gate stopped the move, the role is not allowed, or an
engine rule refused the action). Nothing is written when 2 or 3 is returned,
except that a gate stop is itself recorded in the case log.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from .alerts.parse import FORMATS, LEVEL_SCALES, LEVELS, parse_mapping, parse_time
from .case.phases import PHASES
from .timeline.projection import iso, project, to_json_bytes, to_markdown
from .workspace.config import ROLES, find_root
from .workspace.service import SEVERITIES, Workspace, WorkspaceError, parse_fact_value


def _ws(args: argparse.Namespace) -> Workspace:
    return Workspace(find_root(getattr(args, "ws", None)))


def _actor(args: argparse.Namespace, ws: Workspace) -> str:
    actor = getattr(args, "as_user", None) or os.environ.get("INCMAN_USER")
    if actor:
        return actor
    active = [u.id for u in ws.config.users if not u.disabled]
    if len(active) == 1:
        return active[0]
    raise WorkspaceError("who is acting? pass --as USER or set INCMAN_USER")


def _out(args: argparse.Namespace, data: Any, text: str) -> None:
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, default=str))
    else:
        print(text)


def _time_arg(text: str | None) -> int | None:
    if text is None:
        return None
    ms, assumed = parse_time(text)
    if assumed:
        print(f"note: {text!r} has no time zone; read as UTC", file=sys.stderr)
    return ms


# -- init / users -----------------------------------------------------------------------------
def cmd_init(args: argparse.Namespace) -> int:
    ws, token = Workspace.init(
        args.dir, name=args.workspace_name or Path(args.dir).name, lead_id=args.user, lead_name=args.name or args.user,
        mac_key=not args.no_mac_key, case_prefix=args.case_prefix, default_gate=args.gate,
    )
    ws.close()
    root = Path(args.dir).resolve()
    print(f"created workspace {root}")
    print(f"lead user: {args.user}")
    print(f"web token for {args.user} (shown once; store it in a password manager): {token}")
    print("")
    print("next:")
    print(f"  export INCMAN_WORKSPACE={root} INCMAN_USER={args.user}")
    print("  incman alert import ALERTS.jsonl --playbook suspicious-host-activity --group-by host")
    print("  incman serve            # web UI on http://127.0.0.1:8765")
    return 0


def cmd_user(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        if args.action == "list":
            rows = [{"id": u.id, "name": u.name, "role": u.role, "disabled": u.disabled} for u in ws.config.users]
            _out(args, rows, "\n".join(f"{r['id']:<16} {r['role']:<10} {'disabled' if r['disabled'] else 'active':<9} {r['name']}" for r in rows))
            return 0
        actor = _actor(args, ws)
        if not args.id:
            raise WorkspaceError(f"user {args.action} needs a user id")
        if args.action == "add":
            if not args.role:
                raise WorkspaceError(f"user add needs --role ({', '.join(ROLES)})")
            token = ws.add_user(args.id, name=args.name or args.id, role=args.role, actor=actor)
            print(f"added {args.id} ({args.role}); web token (shown once): {token}")
        elif args.action == "token":
            token = ws.rotate_token(args.id, actor=actor)
            print(f"new web token for {args.id} (shown once; the old one no longer works): {token}")
        elif args.action == "set":
            disabled = True if args.disable else (False if args.enable else None)
            ws.set_user(args.id, actor=actor, role=args.role, disabled=disabled)
            print(f"updated {args.id}")
    return 0


# -- cases -------------------------------------------------------------------------------------
def _case_line(r: dict[str, Any]) -> str:
    return (f"{r['case_id']:<14} {r['status']:<6} {r['phase']:<13} {(r['severity'] or '-'):<8} {r['alerts']:>6} "
            f"{r['open_critical']:>4} {(r['assignee'] or '-'):<12} {iso(r['updated_at'])}  {r['title']}")


def cmd_case(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        if args.action == "list":
            rows = ws.list_cases(status=args.status, query=args.query or "", limit=args.limit)
            header = f"{'case':<14} {'status':<6} {'phase':<13} {'severity':<8} {'alerts':>6} {'crit':>4} {'assignee':<12} {'updated (UTC)':<20}  title"
            _out(args, rows, "\n".join([header] + [_case_line(r) for r in rows]) if rows else "no cases")
            return 0
        if args.action == "open":
            actor = _actor(args, ws)
            if not args.title:
                raise WorkspaceError("case open needs --title")
            cid = ws.open_case(title=args.title, actor=actor, playbook=args.playbook, severity=args.severity, gate=args.gate,
                               description=args.description or "", allow_path=True)
            _out(args, {"case_id": cid}, f"opened {cid}")
            return 0
        if not args.case:
            raise WorkspaceError(f"case {args.action} needs a case id")
        if args.action == "show":
            v = ws.view(args.case)
            rows = v.step_rows()
            data = {"case_id": v.case_id, "title": v.state.title, "status": v.status, "phase": v.state.phase.value, "gate": v.state.gate,
                    "severity": v.severity, "assignee": v.state.assignee, "playbook": v.state.playbook_id, "facts": v.state.facts,
                    "opened_at": v.opened_at, "updated_at": v.updated_at, "events": len(v.events), "alerts": len(v.alerts()),
                    "evidence": v.state.evidence, "steps": rows}
            lines = [f"{v.case_id}  {v.state.title}",
                     f"status {v.status}, phase {v.state.phase.value}, gate {v.state.gate}, severity {v.severity or '-'}, lead {v.state.assignee}",
                     f"opened {iso(v.opened_at)}, updated {iso(v.updated_at)}, {len(v.events)} events, {len(v.alerts())} alerts, {len(v.state.evidence)} evidence items",
                     f"playbook {v.state.playbook_id or 'none'}; facts {json.dumps(v.state.facts)}", ""]
            lines += _step_lines(rows)
            _out(args, data, "\n".join(lines))
            return 0
        if args.action == "timeline":
            v = ws.view(args.case)
            entries = project(v.events)
            if args.no_alerts:
                entries = [e for e in entries if e.type != "signal_received"]
            if args.format == "json":
                sys.stdout.buffer.write(to_json_bytes(entries))
            else:
                sys.stdout.write(to_markdown(entries, title=f"Timeline: {args.case}"))
            return 0
        actor = _actor(args, ws)
        if args.action == "assign":
            if not args.user:
                raise WorkspaceError("case assign needs a user")
            ws.assign_case(args.case, args.user, actor=actor)
            print(f"{args.case}: lead is now {args.user}")
        elif args.action == "close":
            if not args.summary:
                raise WorkspaceError("case close needs --summary")
            ws.close_case(args.case, actor=actor, summary=args.summary, confirm=args.confirm)
            print(f"{args.case}: closed")
    return 0


def _step_lines(rows: list[dict[str, Any]]) -> list[str]:
    out = [f"{'phase':<13} {'w':>1} {'status':<8} {'owner':<10} step"]
    for r in rows:
        extra = ""
        if r["skip_request"]:
            extra = f"  [skip requested by {r['skip_request']['actor']}: {r['skip_request']['reason']}]"
        if r["status"] == "skipped":
            extra = f"  [skipped: {r['reason']}; approved by {r['approved_by']}]"
        if r["when"] and r["status"] == "n/a":
            extra = f"  [applies when {r['when']}]"
        out.append(f"{r['phase']:<13} {r['weight']:>1} {r['status']:<8} {(r['assignee'] or '-'):<10} {r['id']}: {r['name']}{extra}")
    return out


def cmd_step(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        if args.action == "list":
            rows = ws.view(args.case).step_rows()
            _out(args, rows, "\n".join(_step_lines(rows)))
            return 0
        actor = _actor(args, ws)
        if not args.step:
            raise WorkspaceError(f"step {args.action} needs a step id")
        if args.action == "done":
            ws.complete_step(args.case, args.step, actor=actor, note=args.note)
            print(f"{args.case}: {args.step} done")
        elif args.action == "assign":
            if not args.user:
                raise WorkspaceError("step assign needs a user")
            ws.assign_step(args.case, args.step, args.user, actor=actor)
            print(f"{args.case}: {args.step} assigned to {args.user}")
        elif args.action == "skip":
            if not args.reason:
                raise WorkspaceError("step skip needs --reason")
            ev = ws.request_skip(args.case, args.step, actor=actor, reason=args.reason)
            print(f"{args.case}: skip of {args.step} requested (seq {ev.seq}); a lead other than you must approve: incman step approve {args.case} {args.step}"
                  f" (withdraw it with: incman step withdraw {args.case} {args.step})")
        elif args.action == "approve":
            ws.approve_skip(args.case, args.step, actor=actor)
            print(f"{args.case}: skip of {args.step} approved")
        elif args.action == "withdraw":
            ws.withdraw_skip(args.case, args.step, actor=actor)
            print(f"{args.case}: skip request for {args.step} withdrawn")
        elif args.action == "reject":
            ws.reject_skip(args.case, args.step, actor=actor, reason=args.reason or "")
            print(f"{args.case}: skip of {args.step} rejected")
    return 0


def cmd_phase(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        actor = _actor(args, ws)
        target = args.target
        if target == "next":
            target = ws.next_phase(args.case)
            if target is None:
                raise WorkspaceError("the case is in post_incident; close it with: incman case close")
        ws.move_phase(args.case, target, actor=actor, confirm=args.confirm)
        print(f"{args.case}: now in {target}")
    return 0


def cmd_note(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        ev = ws.add_note(args.case, args.text, actor=_actor(args, ws), event_time=_time_arg(args.at))
        print(f"{args.case}: note added (seq {ev.seq})")
    return 0


def cmd_observable(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        ws.add_observable(args.case, args.kind, args.value, actor=_actor(args, ws))
        print(f"{args.case}: observable {args.kind} added")
    return 0


def cmd_fact(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        value = parse_fact_value(args.value)
        ws.set_fact(args.case, args.name, value, actor=_actor(args, ws))
        print(f"{args.case}: {args.name} = {json.dumps(value)}")
    return 0


def cmd_evidence(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        if args.action == "list":
            v = ws.view(args.case)
            rows = [{"id": e.payload["evidence_id"], "sha256": e.payload["sha256"], "size": e.payload.get("size"), "filename": e.payload.get("filename"),
                     "custodian": v.state.evidence[e.payload["evidence_id"]]["custodian"], "description": e.payload.get("description", "")}
                    for e in v.events if e.type == "evidence_registered"]
            _out(args, rows, "\n".join(f"{r['id']:<8} {r['sha256'][:16]}… {r['size']:>10} {r['custodian']:<12} {r['filename'] or ''}  {r['description']}" for r in rows) or "no evidence")
            return 0
        if args.action in ("get", "transfer"):
            args.id = args.id or args.target
        if args.action == "get":
            if not args.id or not args.out:
                raise WorkspaceError("evidence get needs an evidence id and --out FILE")
            path, item = ws.evidence_path(args.case, args.id)
            if Path(args.out).exists():
                raise WorkspaceError(f"{args.out} exists")
            shutil.copyfile(path, args.out)
            print(f"wrote {args.out} (sha256 {item['sha256']})")
            return 0
        actor = _actor(args, ws)
        if args.action == "add":
            if not args.target:
                raise WorkspaceError("evidence add needs a file")
            ev = ws.add_evidence(args.case, args.target, actor=actor, description=args.description or "", evidence_id=args.id)
            print(f"{args.case}: evidence {ev.payload['evidence_id']} sha256 {ev.payload['sha256']} ({ev.payload['size']} bytes)")
        elif args.action == "transfer":
            if not args.id or not args.to or not args.reason:
                raise WorkspaceError("evidence transfer needs an evidence id, --to and --reason")
            ws.transfer_evidence(args.case, args.id, to=args.to, actor=actor, reason=args.reason)
            print(f"{args.case}: custody of {args.id} -> {args.to}")
    return 0


# -- alerts --------------------------------------------------------------------------------------
def cmd_alert(args: argparse.Namespace) -> int:
    import time

    with _ws(args) as ws:
        actor = _actor(args, ws)
        t0 = time.perf_counter()
        result = ws.import_alerts(
            args.file, actor=actor, case_id=args.case, group_by=args.group_by, playbook=args.playbook, title=args.title,
            min_level=args.min_level, fmt=args.format, mapping=parse_mapping(args.map), strict=args.strict,
            dry_run=args.dry_run, gate=args.gate, max_cases=args.max_cases, level_scale=args.level_scale, allow_path=True,
        )
        elapsed = time.perf_counter() - t0
    data = {"records": result.records, "imported": result.imported, "duplicates": result.duplicates,
            "duplicates_in_file": result.duplicates_in_file, "already_imported": result.already_imported,
            "unknown_level": result.unknown_level, "filtered": result.filtered,
            "rejected": len(result.errors), "errors": [{"line": n, "error": e} for n, e in result.errors[:100]],
            "cases": result.cases, "opened": result.opened, "formats": result.formats, "input_sha256": result.evidence_sha256,
            "seconds": round(elapsed, 3), "dry_run": args.dry_run}
    lines = [f"{'dry run: ' if args.dry_run else ''}{result.records} records read ({', '.join(f'{k} {v}' for k, v in result.formats.items()) or 'none recognised'}); "
             f"{result.imported} imported, {result.already_imported} imported before, {result.duplicates_in_file} repeated in the file, "
             f"{result.filtered} below --min-level, {len(result.errors)} rejected; {elapsed:.2f}s"]
    if result.unknown_level:
        lines.append(f"  note: {result.unknown_level} alerts have no level incman can map (kept even with --min-level); "
                     "numeric levels need --level-scale")
    for cid, n in result.cases.items():
        lines.append(f"  {cid}: {n} alerts{' (new case)' if cid in result.opened else ''}")
    for n, e in result.errors[:10]:
        lines.append(f"  rejected line {n}: {e}")
    if len(result.errors) > 10:
        lines.append(f"  ... {len(result.errors) - 10} more rejected (see --json)")
    _out(args, data, "\n".join(lines))
    return 1 if result.errors else 0


# -- reports, bundles, backups -------------------------------------------------------------------
def cmd_report(args: argparse.Namespace) -> int:
    from .report import build_report, to_html, to_json, to_markdown

    with _ws(args) as ws:
        r = build_report(ws, args.case, max_alert_rows=args.max_alert_rows)
    text = {"md": to_markdown, "html": to_html, "json": to_json}[args.format](r)
    if args.out:
        if Path(args.out).exists() and not args.force:
            raise WorkspaceError(f"{args.out} exists (use --force to replace)")
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}; verification {'OK' if r['verification']['ok'] else 'FAILED'}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 1 if (args.fail_on_unverified and not r["verification"]["ok"]) else 0


def cmd_export(args: argparse.Namespace) -> int:
    from .workspace.portable import export_case

    with _ws(args) as ws:
        m = export_case(ws, args.case, args.out, include_evidence=not args.no_evidence)
    print(f"wrote bundle {args.out}: {m['records']} records, head {m['head_hash'][:16]}…, {len(m['files'])} files")
    print(f"check it anywhere with: python3 {Path(args.out) / 'verify_bundle.py'} {args.out}")
    return 0


def cmd_verify_bundle(args: argparse.Namespace) -> int:
    from .workspace.portable import verify_bundle_full

    r = verify_bundle_full(args.bundle, anchors=args.anchors, key_file=args.mac_key_file)
    if args.json:
        print(json.dumps(r, indent=2, sort_keys=True))
    else:
        print(f"case {r['case_id']}: {r['records']} records; anchors {r['anchors_matched']}/{r['anchors_checked']} matched; "
              f"HMAC {'checked' if r['hmac_checked'] else 'not checked (no key)'}; evidence files {r['evidence_checked']}; replay {r.get('replay')}")
        print(f"OK  head seq {r['head_seq']} hash {r['head_hash']}" if r["ok"] else f"FAILED  {len(r['findings'])} finding(s)")
        for f in r["findings"]:
            print(f"  seq {f['seq']}: {f['code']}: {f['detail']}")
    return 0 if r["ok"] else 1


def cmd_backup(args: argparse.Namespace) -> int:
    from .workspace.portable import backup

    with _ws(args) as ws:
        m = backup(ws, args.out, include_keys=args.include_keys)
    print(f"wrote {args.out}: {m['cases']} cases, {len(m['files'])} files, keys {'included' if m['keys_included'] else 'NOT included'}")
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    from .workspace.portable import restore

    m = restore(args.archive, args.to)
    print(f"restored {m['cases']} cases into {args.to}")
    if m.get("warning"):
        print(f"warning: {m['warning']}")
    print(f"check it with: incman ws verify --ws {args.to}")
    return 0


def cmd_wsadmin(args: argparse.Namespace) -> int:
    with _ws(args) as ws:
        if args.action == "info":
            counts = ws.count_cases()
            data = {"root": str(ws.root), "name": ws.config.name, "cases": counts, "users": len(ws.config.users),
                    "anchor_file": str(ws.anchor_path), "hmac": ws.signer is not None}
            _out(args, data, "\n".join(f"{k}: {v}" for k, v in data.items()))
            return 0
        if args.action == "reindex":
            n = ws.reindex()
            print(f"reindexed {n} cases")
            return 0
        import time

        t0 = time.perf_counter()
        results = ws.verify_all(check_evidence=not args.no_evidence)
        elapsed = time.perf_counter() - t0
        failed = [(c, r) for c, r, _ in results if not r.ok]
        records = sum(r.records for _, r, _ in results)
        data = {"cases": len(results), "failed": [{"case_id": c, "findings": [f.__dict__ for f in r.findings]} for c, r in failed],
                "records": records, "seconds": round(elapsed, 3)}
        lines = [f"verified {len(results)} cases, {records} records in {elapsed:.2f}s: {len(results) - len(failed)} OK, {len(failed)} FAILED"]
        for c, r in failed:
            lines.append(f"  {c}: " + "; ".join(f"seq {f.seq} {f.code}" for f in r.findings[:5]))
        _out(args, data, "\n".join(lines))
        return 1 if failed else 0


def cmd_serve(args: argparse.Namespace) -> int:
    from .web.server import serve

    root = find_root(args.ws)
    return serve(root, host=args.host, port=args.port)


# -- parser -----------------------------------------------------------------------------------------
def register(sub: argparse._SubParsersAction) -> None:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ws", help="workspace directory (default: $INCMAN_WORKSPACE, else the nearest parent holding incman-workspace.json)")
    common.add_argument("--as", dest="as_user", metavar="USER", help="acting user (default: $INCMAN_USER; the only user if there is one)")
    common.add_argument("--json", action="store_true", help="machine-readable output")

    p = sub.add_parser("init", help="create a workspace (users, keys, playbooks)", description="Create a new workspace directory with a lead user, an HMAC key and the bundled playbooks.")
    p.add_argument("dir", help="new, empty directory")
    p.add_argument("--user", required=True, help="id of the first (lead) user, e.g. alice")
    p.add_argument("--name", help="display name of that user")
    p.add_argument("--workspace-name", help="name shown in reports (default: directory name)")
    p.add_argument("--case-prefix", default="IR", help="case id prefix (default IR -> IR-2026-0001)")
    p.add_argument("--gate", choices=("none", "soft", "hard"), default="soft", help="default gate for new cases (default soft)")
    p.add_argument("--no-mac-key", action="store_true", help="do not create an HMAC key (method M off)")
    p.set_defaults(func=cmd_init)

    p = sub.add_parser("user", parents=[common], help="manage workspace users and web tokens")
    p.add_argument("action", choices=("list", "add", "token", "set"))
    p.add_argument("id", nargs="?")
    p.add_argument("--role", choices=ROLES)
    p.add_argument("--name")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--disable", action="store_true")
    g.add_argument("--enable", action="store_true")
    p.set_defaults(func=cmd_user)

    p = sub.add_parser("case", parents=[common], help="open, list, show, assign and close cases")
    p.add_argument("action", choices=("list", "open", "show", "assign", "close", "timeline"))
    p.add_argument("case", nargs="?", help="case id (show, assign, close, timeline)")
    p.add_argument("user", nargs="?", help="new lead (assign)")
    p.add_argument("--title")
    p.add_argument("--playbook", help="playbook id (see: incman playbook list) or YAML path")
    p.add_argument("--severity", choices=SEVERITIES)
    p.add_argument("--gate", choices=("none", "soft", "hard"))
    p.add_argument("--description")
    p.add_argument("--summary", help="closing summary (close)")
    p.add_argument("--confirm", action="store_true", help="confirm past a soft gate")
    p.add_argument("--status", choices=("open", "closed", "all"), default="open")
    p.add_argument("--query", help="filter by text in title, id or assignee")
    p.add_argument("--limit", type=int, default=200)
    p.add_argument("--no-alerts", action="store_true", help="timeline: leave out alert entries")
    p.add_argument("--format", choices=("md", "json"), default="md")
    p.set_defaults(func=cmd_case)

    p = sub.add_parser("alert", parents=[common], help="import alerts (Chainsaw/Hayabusa Sigma output, JSON, NDJSON, CSV)",
                       description="Import an alert file. Each new alert becomes a signal in a case; the file itself is registered as evidence.")
    p.add_argument("action", choices=("import",))
    p.add_argument("file")
    p.add_argument("--format", choices=FORMATS, default="auto")
    p.add_argument("--case", help="add all alerts to this existing case")
    p.add_argument("--group-by", choices=("none", "host", "rule", "host+rule"), default="none", help="new cases: one per group (default: one case)")
    p.add_argument("--playbook", help="playbook for new cases")
    p.add_argument("--title", help="title (prefix) for new cases")
    p.add_argument("--gate", choices=("none", "soft", "hard"))
    p.add_argument("--min-level", choices=LEVELS, help="skip alerts below this level (alerts with an unknown level are kept)")
    p.add_argument("--level-scale", choices=sorted(LEVEL_SCALES), help="what numeric levels mean, e.g. 0-15 for Wazuh, 1-5, 0-100 (default: numbers are 'unknown')")
    p.add_argument("--map", action="append", metavar="FIELD=PATH", help="generic JSON: where a field is, e.g. title=rule.name (repeatable)")
    p.add_argument("--strict", action="store_true", help="stop at the first bad record")
    p.add_argument("--dry-run", action="store_true", help="parse and group only; write nothing")
    p.add_argument("--max-cases", type=int, default=50, help="refuse to open more cases than this (default 50)")
    p.set_defaults(func=cmd_alert)

    p = sub.add_parser("step", parents=[common], help="work playbook steps: list, done, assign, skip (request), approve, reject, withdraw (own request)")
    p.add_argument("action", choices=("list", "done", "assign", "skip", "approve", "reject", "withdraw"))
    p.add_argument("case")
    p.add_argument("step", nargs="?")
    p.add_argument("user", nargs="?", help="assignee (assign)")
    p.add_argument("--note")
    p.add_argument("--reason")
    p.set_defaults(func=cmd_step)

    p = sub.add_parser("phase", parents=[common], help="move a case to another phase (forward one at a time, or back)")
    p.add_argument("case")
    p.add_argument("target", choices=["next"] + [ph.value for ph in PHASES])
    p.add_argument("--confirm", action="store_true", help="confirm past a soft gate")
    p.set_defaults(func=cmd_phase)

    p = sub.add_parser("note", parents=[common], help="add a note (optionally dated earlier with --at)")
    p.add_argument("case")
    p.add_argument("text")
    p.add_argument("--at", help="when it happened, ISO 8601 (e.g. 2026-12-01T09:30:00Z)")
    p.set_defaults(func=cmd_note)

    p = sub.add_parser("observable", parents=[common], help="record an observable (ip, domain, hash, account, ...)")
    p.add_argument("case")
    p.add_argument("kind")
    p.add_argument("value")
    p.set_defaults(func=cmd_observable)

    p = sub.add_parser("fact", parents=[common], help="set a fact (severity, or a playbook condition such as backups_usable)")
    p.add_argument("case")
    p.add_argument("name")
    p.add_argument("value", help="true/false, an integer, or text")
    p.set_defaults(func=cmd_fact)

    p = sub.add_parser("evidence", parents=[common], help="register, list, transfer and fetch evidence files")
    p.add_argument("action", choices=("add", "list", "transfer", "get"))
    p.add_argument("case")
    p.add_argument("target", nargs="?", help="add: file to register; transfer/get: evidence id")
    p.add_argument("--id", help="add: evidence id to use (default E001, E002, ...)")
    p.add_argument("--description")
    p.add_argument("--to", help="new custodian (transfer)")
    p.add_argument("--reason")
    p.add_argument("--out", help="destination file (get)")
    p.set_defaults(func=cmd_evidence)

    p = sub.add_parser("report", parents=[common], help="case report: Markdown, single-file HTML or JSON")
    p.add_argument("case")
    p.add_argument("--format", choices=("md", "html", "json"), default="md")
    p.add_argument("--out", help="file to write (default: stdout)")
    p.add_argument("--force", action="store_true", help="replace --out if it exists")
    p.add_argument("--max-alert-rows", type=int, default=500, help="alert rows in the timeline (JSON has all)")
    p.add_argument("--fail-on-unverified", action="store_true", help="exit 1 when verification finds anything")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("export", parents=[common], help="write a self-contained case bundle with a standalone verifier")
    p.add_argument("case")
    p.add_argument("--out", required=True, help="new directory")
    p.add_argument("--no-evidence", action="store_true", help="leave evidence bytes out (hashes stay in the log)")
    p.set_defaults(func=cmd_export)

    p = sub.add_parser("verify-bundle", help="verify an exported bundle (chain, anchors, HMAC, evidence, playbook rules)")
    p.add_argument("bundle")
    p.add_argument("--anchors", help="trusted anchor file kept outside the bundle")
    p.add_argument("--mac-key-file")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_verify_bundle)

    p = sub.add_parser("backup", parents=[common], help="tar.gz of the whole workspace (consistent while the server runs)")
    p.add_argument("--out", required=True)
    p.add_argument("--include-keys", action="store_true", help="also store the HMAC key (keep the archive as secret as the key)")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("restore", help="restore a backup into a new directory")
    p.add_argument("archive")
    p.add_argument("--to", required=True)
    p.set_defaults(func=cmd_restore)

    p = sub.add_parser("ws", parents=[common], help="workspace: info, verify (every case), reindex")
    p.add_argument("action", choices=("info", "verify", "reindex"))
    p.add_argument("--no-evidence", action="store_true", help="verify: skip re-hashing evidence files")
    p.set_defaults(func=cmd_wsadmin)

    p = sub.add_parser("serve", help="local web UI (binds to 127.0.0.1 only; log in with a user's token)")
    p.add_argument("--ws")
    p.add_argument("--host", default="127.0.0.1", help="127.0.0.1, ::1 or localhost (other addresses are refused)")
    p.add_argument("--port", type=int, default=8765)
    p.set_defaults(func=cmd_serve)
