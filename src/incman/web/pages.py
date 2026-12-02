"""HTML pages of the local web UI (v0.3). Every value goes through ``esc``."""

from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import quote

from ..case.phases import PHASES
from ..timeline.projection import describe, iso
from ..workspace.service import SEVERITIES, CaseView


def esc(x: Any) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def u(x: str) -> str:
    return quote(x, safe="")


def layout(title: str, body: str, *, user: str | None = None, role: str | None = None, csrf: str = "", flash: list[tuple[str, str]] = (), head_url: str = "", seq: int = -1) -> str:
    who = ""
    if user:
        who = (f"<span>{esc(user)} <span class=\"pill\">{esc(role)}</span></span>"
               f"<form method=\"post\" action=\"/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{esc(csrf)}\"><button>Log out</button></form>")
    flashes = "".join(f"<div class=\"flash {esc(kind)}\">{esc(msg)}</div>" for kind, msg in flash)
    head_attr = f" data-head-url=\"{esc(head_url)}\" data-seq=\"{seq}\"" if head_url else ""
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{esc(title)} · incman</title><link rel=\"stylesheet\" href=\"/static/app.css\"><script src=\"/static/app.js\" defer></script></head>"
        f"<body{head_attr}><div id=\"stale\">This case changed since the page loaded. <a href=\"\">Reload</a></div>"
        f"<header><a class=\"brand\" href=\"/\">incman</a><span class=\"muted\" id=\"utc-clock\"></span><span class=\"spacer\"></span>{who}</header>"
        f"<main>{flashes}{body}</main></body></html>"
    )


def csrf_field(token: str) -> str:
    return f"<input type=\"hidden\" name=\"csrf\" value=\"{esc(token)}\">"


def login_page(error: str = "", next_url: str = "/") -> str:
    err = f"<div class=\"flash error\">{esc(error)}</div>" if error else ""
    body = (
        "<h1>Log in</h1>" + err +
        "<form method=\"post\" action=\"/login\" class=\"card\" style=\"max-width:420px\">"
        f"<input type=\"hidden\" name=\"next\" value=\"{esc(next_url)}\">"
        "<p><label>User id<br><input type=\"text\" name=\"user\" autocomplete=\"username\" required autofocus></label></p>"
        "<p><label>Token<br><input type=\"password\" name=\"token\" autocomplete=\"current-password\" required size=\"52\"></label></p>"
        "<p><button class=\"primary\">Log in</button></p>"
        "<p class=\"muted\">Tokens are printed by <code>incman init</code>, <code>incman user add</code> and <code>incman user token</code>.</p></form>"
    )
    return layout("Log in", body)


def cases_page(rows: list[dict[str, Any]], counts: dict[str, int], status: str, query: str, playbooks: dict[str, str], csrf: str, can_write: bool) -> str:
    tabs = " · ".join(
        (f"<strong>{esc(s)} ({counts.get(s, sum(counts.values()) if s == 'all' else 0)})</strong>" if s == status
         else f"<a href=\"/?status={s}&amp;q={esc(u(query))}\">{esc(s)} ({counts.get(s, sum(counts.values()) if s == 'all' else 0)})</a>")
        for s in ("open", "closed", "all")
    )
    search = (f"<form method=\"get\" action=\"/\" class=\"inline\"><input type=\"hidden\" name=\"status\" value=\"{esc(status)}\">"
              f"<input type=\"text\" name=\"q\" value=\"{esc(query)}\" placeholder=\"search title, id, assignee\"><button>Search</button></form>")
    trs = []
    for r in rows:
        trs.append(
            f"<tr><td><a href=\"/cases/{esc(u(r['case_id']))}\">{esc(r['case_id'])}</a></td><td>{esc(r['title'])}</td>"
            f"<td>{esc(r['severity'] or '')}</td><td>{esc(r['status'])}</td><td>{esc(r['phase'])}</td><td>{esc(r['assignee'] or '')}</td>"
            f"<td>{r['alerts']}</td><td>{r['open_critical']}{' · skip req.' if r['pending_skips'] else ''}</td>"
            f"<td><span data-since=\"{r['opened_at']}\">{esc(iso(r['opened_at']))}</span></td><td>{esc(iso(r['updated_at']))}</td></tr>"
        )
    table = ("<table><thead><tr><th>case</th><th>title</th><th>severity</th><th>status</th><th>phase</th><th>lead</th><th>alerts</th>"
             "<th>open critical</th><th>age</th><th>updated (UTC)</th></tr></thead><tbody>" + "".join(trs) + "</tbody></table>") if trs else "<p class=\"muted\">No cases.</p>"
    forms = ""
    if can_write:
        pb_opts = "<option value=\"\">(none)</option>" + "".join(f"<option value=\"{esc(pid)}\">{esc(name)}</option>" for pid, name in sorted(playbooks.items(), key=lambda x: x[1]))
        sev_opts = "".join(f"<option>{s}</option>" for s in SEVERITIES)
        forms = (
            "<div class=\"grid\">"
            "<form method=\"post\" action=\"/cases\" class=\"card\"><h2>Open a case</h2>" + csrf_field(csrf) +
            "<p><input type=\"text\" name=\"title\" placeholder=\"title\" required style=\"width:100%\"></p>"
            f"<p><label>Playbook <select name=\"playbook\">{pb_opts}</select></label></p>"
            f"<p><label>Severity <select name=\"severity\">{sev_opts}</select></label> "
            "<label>Gate <select name=\"gate\"><option value=\"\">default</option><option>none</option><option>soft</option><option>hard</option></select></label></p>"
            "<p><textarea name=\"description\" rows=\"2\" placeholder=\"what was reported (optional)\"></textarea></p><button class=\"primary\">Open</button></form>"
            "<form method=\"post\" action=\"/import\" enctype=\"multipart/form-data\" class=\"card\"><h2>Import alerts</h2>" + csrf_field(csrf) +
            "<p><input type=\"file\" name=\"file\" required></p>"
            "<p class=\"muted\">Chainsaw or Hayabusa output (JSON, JSONL, CSV) or generic JSON / NDJSON / CSV.</p>"
            "<p><label>Group into <select name=\"group_by\"><option value=\"none\">one case</option><option value=\"host\">one case per host</option>"
            "<option value=\"rule\">one case per rule</option><option value=\"host+rule\">per host and rule</option></select></label></p>"
            f"<p><label>Playbook <select name=\"playbook\">{pb_opts}</select></label> "
            "<label>Min level <select name=\"min_level\"><option value=\"\">all</option><option>low</option><option>medium</option><option>high</option><option>critical</option></select></label></p>"
            "<p><button class=\"primary\">Import</button></p></form></div>"
        )
    return f"<h1>Cases</h1><p>{tabs} &nbsp; {search}</p>{table}{forms}"


def _phasebar(current: str) -> str:
    idx = [p.value for p in PHASES].index(current)
    return "<div class=\"phasebar\">" + "".join(
        f"<span class=\"{'cur' if i == idx else ('past' if i < idx else '')}\">{esc(p.value)}</span>" for i, p in enumerate(PHASES)
    ) + "</div>"


def case_page(v: CaseView, *, user: str, role: str, csrf: str, users: list[str], alerts_shown: int = 200, verify: dict[str, Any] | None = None) -> str:
    st = v.state
    cid = u(v.case_id)
    can_write = role in ("responder", "lead") and not st.closed
    is_lead = role == "lead"
    act = f"/cases/{cid}/action"

    def form(op: str, inner: str, button: str, cls: str = "", confirm_cls: str = "") -> str:
        return (f"<form method=\"post\" action=\"{act}\" class=\"inline\">{csrf_field(csrf)}<input type=\"hidden\" name=\"op\" value=\"{esc(op)}\">"
                f"{inner}<button class=\"{cls}\">{esc(button)}</button></form>")

    user_opts = "".join(f"<option>{esc(x)}</option>" for x in users)
    parts = [
        f"<h1>{esc(v.case_id)} — {esc(st.title)}</h1>",
        f"<p><span class=\"pill\">{esc(v.status)}</span> <span class=\"pill\">severity {esc(v.severity or 'not set')}</span> "
        f"<span class=\"pill\">gate {esc(st.gate)}</span> lead <strong>{esc(st.assignee or '-')}</strong> · "
        f"playbook {esc(v.playbook.name if v.playbook else 'none')} · opened {esc(iso(v.opened_at))} "
        f"(<span data-since=\"{v.opened_at}\"></span> ago) · {len(v.events)} events</p>",
        _phasebar(st.phase.value),
        f"<p><a href=\"/cases/{cid}/report.html\">Report (HTML)</a> · <a href=\"/cases/{cid}/report.md\">Markdown</a> · "
        f"<a href=\"/cases/{cid}/report.json\">JSON</a> · <a href=\"/cases/{cid}/verify\">Verify chain</a> · <a href=\"/cases/{cid}/timeline\">Full timeline</a></p>",
    ]
    if verify is not None:
        cls = "ok" if verify["ok"] else "error"
        lines = "".join(f"<li>seq {esc(f['seq'])}: {esc(f['code'])}: {esc(f['detail'])}</li>" for f in verify["findings"])
        parts.append(f"<div class=\"flash {cls}\">Verification {'OK' if verify['ok'] else 'FAILED'}: {verify['records']} records, "
                     f"{verify['anchors_matched']}/{verify['anchors_checked']} anchors matched, HMAC {'checked' if verify['hmac'] else 'off'}, "
                     f"evidence bytes checked, {esc(verify['replay'])}<ul>{lines}</ul></div>")
    if can_write:
        nxt = [p.value for p in PHASES]
        i = nxt.index(st.phase.value)
        moves = ""
        if i + 1 < len(nxt):
            moves += form("phase", f"<input type=\"hidden\" name=\"target\" value=\"{nxt[i + 1]}\">"
                          + ("<label><input type=\"checkbox\" name=\"confirm\" value=\"1\"> confirm past open critical steps</label>" if st.gate == "soft" else ""),
                          f"Move to {nxt[i + 1]}", "primary")
        if i > 0:
            back = "".join(f"<option>{esc(p)}</option>" for p in nxt[:i])
            moves += " " + form("phase", f"<select name=\"target\">{back}</select>", "Move back")
        if st.phase.value == "post_incident" and is_lead:
            moves += " " + form("close", "<input type=\"text\" name=\"summary\" placeholder=\"closing summary\" required size=\"40\">"
                                + ("<label><input type=\"checkbox\" name=\"confirm\" value=\"1\"> confirm</label>" if st.gate == "soft" else ""), "Close case", "danger")
        parts.append(f"<div class=\"card\">{moves}</div>")

    rows = v.step_rows()
    if rows:
        parts.append("<h2>Playbook steps</h2>")
        trs = []
        for r in rows:
            st_cls = {"done": "st-done", "skipped": "st-skipped", "open": "st-open", "n/a": "st-na"}[r["status"]]
            info = ""
            if r["status"] == "done":
                info = f"{esc(r['by'])} {esc(iso(r['at']))}" + (f" — {esc(r['reason'])}" if r["reason"] else "")
            elif r["status"] == "skipped":
                info = f"skipped by {esc(r['by'])}, approved by {esc(r['approved_by'])}: {esc(r['reason'])}"
            elif r["status"] == "n/a":
                info = f"applies when {esc(r['when'])}"
            actions = ""
            if can_write and r["status"] == "open":
                actions += form("step_done", f"<input type=\"hidden\" name=\"step\" value=\"{esc(r['id'])}\"><input type=\"text\" name=\"note\" placeholder=\"note\" size=\"18\">", "Done", "primary")
                actions += form("step_assign", f"<input type=\"hidden\" name=\"step\" value=\"{esc(r['id'])}\"><select name=\"assignee\">{user_opts}</select>", "Assign")
                if r["skip_request"]:
                    req = r["skip_request"]
                    info += f" <strong>skip requested by {esc(req['actor'])}: {esc(req['reason'])}</strong>"
                    if req["actor"] == user:
                        actions += form("skip_withdraw", f"<input type=\"hidden\" name=\"step\" value=\"{esc(r['id'])}\">", "Withdraw request")
                    if is_lead and req["actor"] != user:
                        actions += form("skip_approve", f"<input type=\"hidden\" name=\"step\" value=\"{esc(r['id'])}\">", "Approve skip")
                        actions += form("skip_reject", f"<input type=\"hidden\" name=\"step\" value=\"{esc(r['id'])}\"><input type=\"text\" name=\"reason\" placeholder=\"why\" size=\"12\">", "Reject", "danger")
                else:
                    actions += form("skip_request", f"<input type=\"hidden\" name=\"step\" value=\"{esc(r['id'])}\"><input type=\"text\" name=\"reason\" placeholder=\"reason to skip\" size=\"16\" required>", "Request skip")
            guidance = "".join(f"<li>{esc(g)}</li>" for g in r["guidance"])
            trs.append(
                f"<tr><td>{esc(r['phase'])}</td><td class=\"{'crit' if r['critical'] else ''}\">{esc(r['name'])}<br><code>{esc(r['id'])}</code> w{r['weight']}"
                f"{'<ul class=muted>' + guidance + '</ul>' if guidance else ''}</td><td class=\"{st_cls}\">{esc(r['status'])}</td>"
                f"<td>{esc(r['assignee'] or '')}</td><td>{info}</td><td>{actions}</td></tr>"
            )
        parts.append("<table><thead><tr><th>phase</th><th>step</th><th>status</th><th>owner</th><th>detail</th><th></th></tr></thead><tbody>" + "".join(trs) + "</tbody></table>")

    side = []
    facts = "".join(f"<li><code>{esc(k)}</code> = {esc(json.dumps(val))}</li>" for k, val in sorted(st.facts.items()))
    fact_form = ""
    if can_write:
        names = v.playbook.facts if v.playbook else []
        datalist = "".join(f"<option value=\"{esc(n)}\">" for n in ["severity", *names])
        fact_form = form("fact", f"<input type=\"text\" name=\"name\" list=\"factnames\" placeholder=\"fact\" size=\"14\" required><datalist id=\"factnames\">{datalist}</datalist>"
                         "<input type=\"text\" name=\"value\" placeholder=\"true / false / text\" size=\"12\" required>", "Set")
        fact_form += form("assign", f"<select name=\"assignee\">{user_opts}</select>", "Set lead")
    side.append(f"<div class=\"card\"><h2>Facts</h2><ul>{facts or '<li class=muted>none</li>'}</ul>{fact_form}</div>")
    note_form = ""
    if can_write:
        note_form = form("note", "<textarea name=\"text\" rows=\"2\" required placeholder=\"what happened / what you did\"></textarea>"
                         "<label class=\"muted\">happened at (UTC, optional) <input type=\"datetime-local\" name=\"at\" step=\"1\"></label>", "Add note")
        note_form += form("observable", "<input type=\"text\" name=\"kind\" placeholder=\"ip / domain / sha256 / account\" size=\"14\" required>"
                          "<input type=\"text\" name=\"value\" placeholder=\"value\" size=\"18\" required>", "Add observable")
    side.append(f"<div class=\"card\"><h2>Notes</h2>{note_form}</div>")
    parts.append("<div class=\"grid\">" + "".join(side) + "</div>")

    ev_rows = []
    for e in v.events:
        if e.type == "evidence_registered":
            p = e.payload
            item = st.evidence.get(p["evidence_id"], {})
            transfer = ""
            if can_write:
                transfer = form("evidence_transfer", f"<input type=\"hidden\" name=\"evidence_id\" value=\"{esc(p['evidence_id'])}\">"
                                f"<input type=\"text\" name=\"to\" list=\"users\" placeholder=\"to\" size=\"10\" required>"
                                "<input type=\"text\" name=\"reason\" placeholder=\"reason\" size=\"12\" required>", "Transfer")
            ev_rows.append(f"<tr><td>{esc(p['evidence_id'])}</td><td><a href=\"/cases/{cid}/evidence/{esc(u(p['evidence_id']))}\">{esc(p.get('filename') or 'download')}</a></td>"
                           f"<td><code>{esc(p['sha256'])}</code></td><td>{esc(p.get('size'))}</td><td>{esc(item.get('custodian'))}</td><td>{esc(p.get('description'))}</td><td>{transfer}</td></tr>")
    upload = ""
    if can_write:
        upload = (f"<form method=\"post\" action=\"{act}\" enctype=\"multipart/form-data\" class=\"inline\">{csrf_field(csrf)}<input type=\"hidden\" name=\"op\" value=\"evidence_add\">"
                  "<input type=\"file\" name=\"file\" required><input type=\"text\" name=\"description\" placeholder=\"description\" size=\"24\"><button>Register evidence</button></form>"
                  f"<datalist id=\"users\">{''.join(f'<option value=\"{esc(x)}\">' for x in users)}</datalist>")
    parts.append(f"<h2>Evidence ({len(ev_rows)})</h2>{upload}" + ("<table><thead><tr><th>id</th><th>file</th><th>sha256</th><th>bytes</th><th>custodian</th><th>description</th><th></th></tr></thead><tbody>"
                 + "".join(ev_rows) + "</tbody></table>" if ev_rows else ""))

    alerts = v.alerts()
    if alerts:
        trs = []
        for e in alerts[:alerts_shown]:
            a = e.payload.get("alert") or {}
            trs.append(f"<tr><td>{esc(iso(e.event_time))}</td><td>{esc(a.get('level'))}</td><td>{esc(a.get('title') or e.payload.get('summary'))}</td>"
                       f"<td>{esc(a.get('host'))}</td><td>{esc(a.get('user'))}</td><td class=\"muted\">{esc(a.get('ref'))}</td></tr>")
        more = f"<p class=\"muted\">{len(alerts) - alerts_shown} more in the JSON report.</p>" if len(alerts) > alerts_shown else ""
        parts.append(f"<h2>Alerts ({len(alerts)})</h2><table><thead><tr><th>time (UTC)</th><th>level</th><th>rule</th><th>host</th><th>user</th><th>source</th></tr></thead><tbody>"
                     + "".join(trs) + "</tbody></table>" + more)

    recent = [e for e in v.events if e.type != "signal_received"][-40:]
    parts.append("<h2>Recent activity</h2><table><thead><tr><th>recorded (UTC)</th><th>actor</th><th>entry</th></tr></thead><tbody>" + "".join(
        f"<tr><td>{esc(iso(e.record_time))}</td><td>{esc(e.actor)}</td><td>{esc(describe(e))}</td></tr>" for e in reversed(recent)) + "</tbody></table>")
    return "".join(parts)


def timeline_page(v: CaseView) -> str:
    from ..timeline.projection import project

    rows = "".join(
        f"<tr><td>{esc(iso(t.event_time))}</td><td>{esc(iso(t.record_time) if t.lag_ms else '')}</td><td>{t.seq}</td><td>{esc(t.actor)}</td><td>{esc(t.summary)}</td></tr>"
        for t in project(v.events)
    )
    return (f"<h1>Timeline — <a href=\"/cases/{esc(u(v.case_id))}\">{esc(v.case_id)}</a></h1><p class=\"muted\">Every event, ordered by when it happened.</p>"
            "<table><thead><tr><th>event time (UTC)</th><th>recorded</th><th>seq</th><th>actor</th><th>entry</th></tr></thead><tbody>" + rows + "</tbody></table>")
