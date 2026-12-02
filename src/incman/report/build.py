"""Build a case report from the event log (v0.3).

Everything in the report comes from replaying the case's events and from
verifying them (hash chain, H anchors, HMAC, evidence bytes, engine rules).
The derived index is not used. The HTML is a single file with inline CSS, no
scripts and a restrictive Content-Security-Policy; every value is escaped.
"""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict
from typing import TYPE_CHECKING, Any

from .. import __version__
from ..case.phases import PHASES
from ..timeline.projection import describe, iso

if TYPE_CHECKING:
    from ..workspace.service import Workspace

REPORT_FORMAT = "incman-report/v1"
TIMELINE_TYPES = frozenset(
    {
        "case_opened", "assigned", "signal_received", "note_added", "observable_added", "fact_set", "step_completed",
        "step_skipped", "step_assigned", "skip_requested", "skip_rejected", "skip_withdrawn", "gate_warning", "gate_blocked",
        "phase_changed", "case_closed", "evidence_registered", "evidence_transferred",
    }
)


def _dur(ms: int | None) -> str:
    if ms is None:
        return ""
    minutes = ms // 60_000
    days, rem = divmod(minutes, 1440)
    hours, mins = divmod(rem, 60)
    return (f"{days}d " if days else "") + f"{hours}h {mins:02d}m"


def build_report(ws: "Workspace", case_id: str, *, max_alert_rows: int = 500, verify: bool = True) -> dict[str, Any]:
    view = ws.view(case_id)
    st, events, pb = view.state, view.events, view.playbook
    opened = events[0]
    closed = next((e for e in events if e.type == "case_closed"), None)

    phase_history = []
    for e in events:
        if e.type == "phase_changed":
            phase_history.append({"at": e.record_time, "from": e.payload["from"], "to": e.payload["to"], "by": e.actor,
                                  "direction": e.payload.get("direction"), "open_critical": e.payload.get("open_critical", [])})
    first_reach: dict[str, int] = {"detection": opened.record_time}
    for p in phase_history:
        first_reach.setdefault(p["to"], p["at"])
    milestones = {
        f"time_to_{ph.value}": (first_reach[ph.value] - opened.record_time) if ph.value in first_reach else None for ph in PHASES[1:]
    }
    milestones["time_to_close"] = (closed.record_time - opened.record_time) if closed else None

    alerts = [e for e in events if e.type == "signal_received"]
    by_rule: dict[tuple[str, str], dict[str, Any]] = {}
    for e in alerts:
        a = e.payload.get("alert") or {}
        key = (a.get("title") or e.payload.get("summary", ""), a.get("level", ""))
        row = by_rule.setdefault(key, {"title": key[0], "level": key[1], "count": 0, "hosts": set(), "first": e.event_time, "last": e.event_time})
        row["count"] += 1
        if a.get("host"):
            row["hosts"].add(a["host"])
        row["first"], row["last"] = min(row["first"], e.event_time), max(row["last"], e.event_time)
    rules = sorted(by_rule.values(), key=lambda r: (-r["count"], r["title"]))
    for r in rules:
        r["hosts"] = sorted(r["hosts"])
    alert_rows = [
        {"seq": e.seq, "time": e.event_time, "level": (e.payload.get("alert") or {}).get("level"), "title": (e.payload.get("alert") or {}).get("title", e.payload.get("summary")),
         "host": (e.payload.get("alert") or {}).get("host"), "user": (e.payload.get("alert") or {}).get("user"),
         "ref": (e.payload.get("alert") or {}).get("ref"), "source": e.payload.get("source")}
        for e in alerts
    ]

    custody: dict[str, list[dict[str, Any]]] = defaultdict(list)
    evidence = []
    for e in events:
        p = e.payload
        if e.type == "evidence_registered":
            evidence.append({"id": p["evidence_id"], "sha256": p["sha256"], "size": p.get("size"), "filename": p.get("filename"),
                             "description": p.get("description", ""), "registered_by": e.actor, "registered_at": e.record_time,
                             "seq": e.seq})
        elif e.type == "evidence_transferred":
            custody[p["evidence_id"]].append({"at": e.record_time, "from": p["from"], "to": p["to"], "by": e.actor, "reason": p.get("reason", "")})
    for item in evidence:
        item["custody"] = custody.get(item["id"], [])
        item["custodian"] = st.evidence.get(item["id"], {}).get("custodian")

    notes = [{"at": e.event_time, "recorded_at": e.record_time, "by": e.actor, "text": e.payload["text"]} for e in events if e.type == "note_added"]
    observables = [{"kind": e.payload["kind"], "value": e.payload["value"], "by": e.actor, "at": e.record_time} for e in events if e.type == "observable_added"]
    gate_events = [{"at": e.record_time, "type": e.type, "by": e.actor, "to": e.payload.get("to"), "unresolved": e.payload.get("unresolved", [])}
                   for e in events if e.type in ("gate_warning", "gate_blocked")]
    timeline = sorted(
        ({"seq": e.seq, "event_time": e.event_time, "record_time": e.record_time, "actor": e.actor, "type": e.type, "text": describe(e)}
         for e in events if e.type in TIMELINE_TYPES),
        key=lambda x: (x["event_time"], x["seq"]),
    )

    verification: dict[str, Any] | None = None
    if verify:
        report, note = ws.verify_case(case_id)
        verification = {
            "ok": report.ok, "records": report.records, "head_seq": report.head_seq, "head_hash": report.head_hash,
            "anchors_checked": report.anchors_checked, "anchors_matched": report.anchors_matched,
            "records_after_last_anchor": report.records_after_last_anchor, "hmac_checked": report.macs_checked,
            "evidence_checked": True, "replay": note, "verified_at": ws.now(),
            "findings": [{"code": f.code, "seq": f.seq, "detail": f.detail} for f in report.findings],
        }

    rows = view.step_rows()
    return {
        "format": REPORT_FORMAT,
        "incman_version": __version__,
        "generated_at": ws.now(),
        "workspace": ws.config.name,
        "case": {
            "id": case_id, "title": st.title, "status": view.status, "phase": st.phase.value, "gate": st.gate,
            "severity": view.severity, "assignee": st.assignee, "opened_at": opened.record_time, "opened_by": opened.actor,
            "closed_at": closed.record_time if closed else None, "updated_at": events[-1].record_time, "events": len(events),
            "summary": closed.payload.get("summary", "") if closed else "",
            "playbook": None if pb is None else {"id": pb.id, "name": pb.name, "version": pb.version, "sha256": pb.sha256},
        },
        "milestones": milestones,
        "facts": dict(sorted(st.facts.items())),
        "steps": rows,
        "step_counts": dict(Counter(r["status"] for r in rows)),
        "open_critical": [r["id"] for r in rows if r["critical"] and r["status"] == "open"],
        "phase_history": phase_history,
        "gate_events": gate_events,
        "alerts": {"count": len(alerts), "by_rule": rules, "items": alert_rows, "rows_shown": min(len(alert_rows), max_alert_rows)},
        "evidence": evidence,
        "notes": notes,
        "observables": observables,
        "timeline": timeline,
        "verification": verification,
        "max_alert_rows": max_alert_rows,
    }


def to_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _md(text: Any) -> str:
    s = "" if text is None else str(text)
    # table-safe and inert: no raw HTML, no link or image syntax from input (review V3-m7)
    s = s.replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("[", "&#91;").replace("]", "&#93;")


def _t(ms: int | None) -> str:
    return "" if ms is None else iso(ms)


def _verification_line(v: dict[str, Any] | None) -> str:
    if v is None:
        return "not run"
    head = f"{'OK' if v['ok'] else 'FAILED'}: {v['records']} records, head `{(v['head_hash'] or '')[:16]}…`, "
    head += f"{v['anchors_matched']}/{v['anchors_checked']} anchors matched, HMAC {'checked' if v['hmac_checked'] else 'not configured'}, "
    head += f"evidence bytes checked, {v['replay']}"
    return head


def _limit_timeline(r: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    limit = r["max_alert_rows"]
    out, hidden, shown_alerts = [], 0, 0
    for item in r["timeline"]:
        if item["type"] == "signal_received":
            if shown_alerts >= limit:
                hidden += 1
                continue
            shown_alerts += 1
        out.append(item)
    return out, hidden


def to_markdown(r: dict[str, Any]) -> str:
    c, v = r["case"], r["verification"]
    L: list[str] = []
    L.append(f"# Incident report: {_md(c['id'])} — {_md(c['title'])}")
    L.append("")
    L.append(f"Generated {_t(r['generated_at'])} by incman {r['incman_version']} from the case's event log (workspace: {_md(r['workspace'])}).")
    L.append("")
    L.append(f"**Integrity:** {_verification_line(v)}")
    L.append("")
    L.append("## Summary")
    L.append("")
    L.append("| field | value |")
    L.append("|---|---|")
    pb = c["playbook"]
    for k, val in (
        ("status", c["status"]), ("phase", c["phase"]), ("severity", c["severity"] or "not set"), ("lead / assignee", c["assignee"]),
        ("gate", c["gate"]), ("playbook", f"{pb['name']} ({pb['id']} v{pb['version']})" if pb else "none"),
        ("opened", f"{_t(c['opened_at'])} by {c['opened_by']}"), ("closed", _t(c["closed_at"]) or "open"),
        ("alerts", r["alerts"]["count"]), ("evidence items", len(r["evidence"])), ("events in log", c["events"]),
    ):
        L.append(f"| {k} | {_md(val)} |")
    if c["summary"]:
        L += ["", f"Closing summary: {_md(c['summary'])}"]
    L += ["", "### Milestones (from case opening)", "", "| milestone | elapsed |", "|---|---|"]
    for k, ms in r["milestones"].items():
        L.append(f"| {k.replace('_', ' ')} | {_dur(ms) or 'not reached'} |")
    if r["facts"]:
        L += ["", "### Facts", "", "| fact | value |", "|---|---|"] + [f"| {_md(k)} | {_md(json.dumps(val))} |" for k, val in r["facts"].items()]

    L += ["", "## Playbook steps", ""]
    if r["steps"]:
        counts = r["step_counts"]
        L.append(", ".join(f"{k}: {counts[k]}" for k in sorted(counts)) + (f". **Open critical: {', '.join(r['open_critical'])}**" if r["open_critical"] else ". No open critical step."))
        L += ["", "| phase | step | weight | status | owner | by / approved | when | note or reason |", "|---|---|---|---|---|---|---|---|"]
        for s in r["steps"]:
            by = s["by"] or ""
            if s["approved_by"]:
                by += f" / {s['approved_by']}"
            L.append(f"| {s['phase']} | {_md(s['name'])} (`{s['id']}`) | {s['weight']} | {s['status']} | {_md(s['assignee'] or '')} | {_md(by)} | {_t(s['at'])} | {_md(s['reason'] or '')} |")
    else:
        L.append("No playbook.")
    if r["gate_events"]:
        L += ["", "Gate stops:", ""] + [f"- {_t(g['at'])} {g['type']} by {_md(g['by'])} before {g['to']}: {_md(', '.join(g['unresolved']))}" for g in r["gate_events"]]

    a = r["alerts"]
    L += ["", f"## Alerts ({a['count']})", ""]
    if a["count"]:
        L += ["| rule | level | count | hosts | first | last |", "|---|---|---|---|---|---|"]
        for row in a["by_rule"]:
            hosts = ", ".join(row["hosts"][:5]) + (f" +{len(row['hosts']) - 5}" if len(row["hosts"]) > 5 else "")
            L.append(f"| {_md(row['title'])} | {_md(row['level'])} | {row['count']} | {_md(hosts)} | {_t(row['first'])} | {_t(row['last'])} |")
    L += ["", f"## Evidence ({len(r['evidence'])})", ""]
    if r["evidence"]:
        L += ["| id | file | sha256 | bytes | registered | custodian | description |", "|---|---|---|---|---|---|---|"]
        for e in r["evidence"]:
            L.append(f"| {_md(e['id'])} | {_md(e['filename'] or '')} | `{e['sha256']}` | {e['size']} | {_t(e['registered_at'])} by {_md(e['registered_by'])} | {_md(e['custodian'])} | {_md(e['description'])} |")
        for e in r["evidence"]:
            for t in e["custody"]:
                L.append(f"- {_md(e['id'])}: {_t(t['at'])} custody {_md(t['from'])} → {_md(t['to'])} (by {_md(t['by'])}): {_md(t['reason'])}")
    if r["observables"]:
        L += ["", "## Observables", "", "| kind | value | added by |", "|---|---|---|"] + [f"| {_md(o['kind'])} | `{_md(o['value'])}` | {_md(o['by'])} |" for o in r["observables"]]
    if r["notes"]:
        L += ["", "## Notes", ""] + [f"- {_t(n['at'])} ({_md(n['by'])}{', recorded ' + _t(n['recorded_at']) if n['recorded_at'] != n['at'] else ''}): {_md(n['text'])}" for n in r["notes"]]
    timeline, hidden = _limit_timeline(r)
    L += ["", "## Timeline", "", "Ordered by event time; *recorded* shows when it was written down if later.", ""]
    L += ["| event time (UTC) | recorded | actor | entry |", "|---|---|---|---|"]
    for t in timeline:
        rec = _t(t["record_time"]) if t["record_time"] != t["event_time"] else ""
        L.append(f"| {_t(t['event_time'])} | {rec} | {_md(t['actor'])} | {_md(t['text'])} |")
    if hidden:
        L.append(f"\n{hidden} more alert entries are not listed here (see the JSON report).")
    L += ["", "## Verification", "", _verification_line(v)]
    if v and v["findings"]:
        L += ["", "| seq | code | detail |", "|---|---|---|"] + [f"| {f['seq']} | {f['code']} | {_md(f['detail'])} |" for f in v["findings"]]
    if v:
        L += ["", f"Head hash: `{v['head_hash']}` (seq {v['head_seq']}). Re-check independently with the exported bundle: `python3 verify_bundle.py BUNDLE_DIR`."]
    return "\n".join(L) + "\n"


_CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:2rem auto;max-width:1100px;padding:0 1rem;color:#1b1f24;background:#fff}
h1{font-size:1.5rem;margin-bottom:.2rem}h2{font-size:1.15rem;margin-top:2rem;border-bottom:1px solid #d0d7de;padding-bottom:.2rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{border:1px solid #d0d7de;padding:.3rem .45rem;text-align:left;vertical-align:top}
th{background:#f6f8fa}code{font:12px ui-monospace,Menlo,monospace;word-break:break-all}.muted{color:#57606a}
.ok{color:#116329;font-weight:600}.bad{color:#a40e26;font-weight:600}.badge{display:inline-block;padding:0 .4rem;border-radius:.6rem;background:#eaeef2}
.critical{background:#ffebe9}.done{color:#116329}.skipped{color:#9a6700}.open{color:#a40e26}
@media (prefers-color-scheme:dark){body{background:#0d1117;color:#e6edf3}th{background:#161b22}th,td{border-color:#30363d}.badge{background:#30363d}.critical{background:#3d1d20}.muted{color:#8b949e}}
"""


def _h(x: Any) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _table(head: list[str], rows: list[list[str]]) -> str:
    out = ["<table><thead><tr>", *[f"<th>{_h(h)}</th>" for h in head], "</tr></thead><tbody>"]
    for row in rows:
        out.append("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>")
    out.append("</tbody></table>")
    return "".join(out)


def to_html(r: dict[str, Any]) -> str:
    c, v = r["case"], r["verification"]
    pb = c["playbook"]
    ok_cls = "ok" if v and v["ok"] else "bad"
    parts = [
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        f"<title>{_h(c['id'])} — {_h(c['title'])}</title><style>{_CSS}</style></head><body>",
        f"<h1>{_h(c['id'])} — {_h(c['title'])}</h1>",
        f"<p class=\"muted\">Generated {_h(_t(r['generated_at']))} by incman {_h(r['incman_version'])} from the case's event log (workspace: {_h(r['workspace'])}).</p>",
        f"<p><strong>Integrity:</strong> <span class=\"{ok_cls}\">{_h(_verification_line(v))}</span></p>",
        "<h2>Summary</h2>",
        _table(["field", "value"], [[_h(k), _h(val)] for k, val in (
            ("status", c["status"]), ("phase", c["phase"]), ("severity", c["severity"] or "not set"), ("lead / assignee", c["assignee"]),
            ("gate", c["gate"]), ("playbook", f"{pb['name']} ({pb['id']} v{pb['version']})" if pb else "none"),
            ("opened", f"{_t(c['opened_at'])} by {c['opened_by']}"), ("closed", _t(c["closed_at"]) or "open"),
            ("alerts", r["alerts"]["count"]), ("evidence items", len(r["evidence"])), ("events in log", c["events"]),
        )]),
    ]
    if c["summary"]:
        parts.append(f"<p>Closing summary: {_h(c['summary'])}</p>")
    parts.append(_table(["milestone", "elapsed from opening"], [[_h(k.replace("_", " ")), _h(_dur(ms) or "not reached")] for k, ms in r["milestones"].items()]))
    if r["facts"]:
        parts.append(_table(["fact", "value"], [[_h(k), _h(json.dumps(val))] for k, val in r["facts"].items()]))
    parts.append("<h2>Playbook steps</h2>")
    if r["steps"]:
        if r["open_critical"]:
            parts.append(f"<p class=\"bad\">Open critical steps: {_h(', '.join(r['open_critical']))}</p>")
        rows = []
        for s in r["steps"]:
            by = (s["by"] or "") + (f" / approved {s['approved_by']}" if s["approved_by"] else "")
            name = f"{_h(s['name'])} <code>{_h(s['id'])}</code>"
            rows.append([_h(s["phase"]), name, _h(s["weight"]), f"<span class=\"{_h(s['status'].replace('/', ''))}\">{_h(s['status'])}</span>",
                         _h(s["assignee"] or ""), _h(by), _h(_t(s["at"])), _h(s["reason"] or "")])
        parts.append(_table(["phase", "step", "weight", "status", "owner", "by", "when", "note or reason"], rows))
    else:
        parts.append("<p>No playbook.</p>")
    if r["gate_events"]:
        parts.append("<ul>" + "".join(f"<li>{_h(_t(g['at']))} {_h(g['type'])} by {_h(g['by'])} before {_h(g['to'])}: {_h(', '.join(g['unresolved']))}</li>" for g in r["gate_events"]) + "</ul>")
    a = r["alerts"]
    parts.append(f"<h2>Alerts ({a['count']})</h2>")
    if a["count"]:
        parts.append(_table(["rule", "level", "count", "hosts", "first", "last"], [
            [_h(x["title"]), _h(x["level"]), _h(x["count"]), _h(", ".join(x["hosts"][:5]) + (f" +{len(x['hosts']) - 5}" if len(x["hosts"]) > 5 else "")), _h(_t(x["first"])), _h(_t(x["last"]))]
            for x in a["by_rule"]
        ]))
    parts.append(f"<h2>Evidence ({len(r['evidence'])})</h2>")
    if r["evidence"]:
        parts.append(_table(["id", "file", "sha256", "bytes", "registered", "custodian", "description"], [
            [_h(e["id"]), _h(e["filename"] or ""), f"<code>{_h(e['sha256'])}</code>", _h(e["size"]), _h(f"{_t(e['registered_at'])} by {e['registered_by']}"), _h(e["custodian"]), _h(e["description"])]
            for e in r["evidence"]
        ]))
        custody = [f"<li>{_h(e['id'])}: {_h(_t(t['at']))} {_h(t['from'])} → {_h(t['to'])} (by {_h(t['by'])}): {_h(t['reason'])}</li>" for e in r["evidence"] for t in e["custody"]]
        if custody:
            parts.append("<ul>" + "".join(custody) + "</ul>")
    if r["observables"]:
        parts.append("<h2>Observables</h2>" + _table(["kind", "value", "added by"], [[_h(o["kind"]), f"<code>{_h(o['value'])}</code>", _h(o["by"])] for o in r["observables"]]))
    if r["notes"]:
        parts.append("<h2>Notes</h2><ul>" + "".join(f"<li>{_h(_t(n['at']))} ({_h(n['by'])}): {_h(n['text'])}</li>" for n in r["notes"]) + "</ul>")
    timeline, hidden = _limit_timeline(r)
    parts.append("<h2>Timeline</h2><p class=\"muted\">Ordered by event time; <em>recorded</em> shows when it was written down if later.</p>")
    parts.append(_table(["event time (UTC)", "recorded", "actor", "entry"], [
        [_h(_t(t["event_time"])), _h(_t(t["record_time"]) if t["record_time"] != t["event_time"] else ""), _h(t["actor"]), _h(t["text"])] for t in timeline
    ]))
    if hidden:
        parts.append(f"<p class=\"muted\">{hidden} more alert entries are not listed here (see the JSON report).</p>")
    parts.append("<h2>Verification</h2>")
    parts.append(f"<p class=\"{ok_cls}\">{_h(_verification_line(v))}</p>")
    if v and v["findings"]:
        parts.append(_table(["seq", "code", "detail"], [[_h(f["seq"]), _h(f["code"]), _h(f["detail"])] for f in v["findings"]]))
    if v:
        parts.append(f"<p class=\"muted\">Head hash <code>{_h(v['head_hash'])}</code> (seq {_h(v['head_seq'])}).</p>")
    parts.append("</body></html>\n")
    return "".join(parts)
