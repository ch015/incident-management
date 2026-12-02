"""Review v0.3: V3-M3 (bad records stop the import, partial writes), V3-m1 (Hayabusa -t json),
V3-m2 (numeric levels), V3-m5 (duplicate counting), V3-m7 (Markdown escaping), N3 (case titles), N4 (epoch units)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from incman.alerts.parse import AlertError, norm_level, parse_file, parse_time
from incman.cli import main
from incman.workspace.service import Workspace, WorkspaceError

GOOD = {"title": "good alert", "@timestamp": "2026-01-01T00:00:00Z", "host": "h2.example"}


@pytest.fixture
def ws(tmp_path):
    w, _ = Workspace.init(tmp_path / "ws", name="t", lead_id="lead", lead_name="L")
    yield w
    w.close()


BAD_NDJSON = [
    '{"title":"x","time":Infinity}',
    '{"title":"x","time":NaN}',
    '{"title":"x","time":"2026-01-01T00:00:00+99:00"}',
    '{"title":"x","time":-99999999999999999999}',
    '{"title":"x","time":"9999-01-01T00:00:00Z"}',
    '{"group":"Sigma","kind":"individual","name":"n","timestamp":"2026-01-01T00:00:00Z","document":{"data":{"Event":{"System":"oops"}}}}',
]


@pytest.mark.parametrize("bad", BAD_NDJSON)
def test_bad_record_is_rejected_with_line_and_the_rest_imported(ws, tmp_path, bad):
    f = tmp_path / "a.ndjson"
    f.write_text(bad + "\n" + json.dumps(GOOD) + "\n")
    r = parse_file(f)
    assert [line for line, _ in r.errors] == [1] and len(r.alerts) == 1
    res = ws.import_alerts(f, actor="lead")
    assert res.imported == 1 and len(res.errors) == 1


def test_csv_big_field_and_bad_bytes(ws, tmp_path):
    f = tmp_path / "a.csv"
    big = "A" * 200_000
    f.write_bytes(
        b"Timestamp,RuleTitle,Level,Computer,Details\n"
        + f"2026-01-01T00:00:00Z,Big ScriptBlock,high,h1,{big}\n".encode()
        + b"2026-01-01T00:00:01Z,Bad \xff\xfe bytes,high,h1,x\n"
        + b"2026-01-01T00:00:02Z,Fine,high,h1,x\n"
    )
    r = parse_file(f)
    assert [a.title for a in r.alerts] == ["Big ScriptBlock", "Fine"]
    assert [line for line, _ in r.errors] == [3] and "UTF-8" in r.errors[0][1]


def test_failed_import_writes_nothing(ws, tmp_path, monkeypatch):
    f = tmp_path / "a.ndjson"
    f.write_text(json.dumps({**GOOD, "host": "aaa"}) + "\n" + json.dumps({**GOOD, "host": "zzz"}) + "\n")
    real = ws._import_into
    calls = []

    def boom(case_id, *a, **k):
        calls.append(case_id)
        if len(calls) == 2:
            raise WorkspaceError("disk full (simulated)")
        return real(case_id, *a, **k)

    monkeypatch.setattr(ws, "_import_into", boom)
    with pytest.raises(WorkspaceError, match="simulated"):
        ws.import_alerts(f, actor="lead", group_by="host")
    assert ws.case_ids() == [] and ws.list_cases(status="all") == []
    anchors = ws.anchor_path.read_text() if ws.anchor_path.exists() else ""
    assert anchors == ""  # no anchor for records that were rolled back
    monkeypatch.undo()
    res = ws.import_alerts(f, actor="lead", group_by="host")
    assert res.imported == 2 and all(r.ok for _, r, _ in ws.verify_all())


def test_cli_exit_code_for_partly_bad_file(tmp_path, monkeypatch, capsys):
    d = tmp_path / "w"
    main(["init", str(d), "--user", "lead"])
    monkeypatch.setenv("INCMAN_WORKSPACE", str(d))
    f = tmp_path / "a.ndjson"
    f.write_text(BAD_NDJSON[0] + "\n" + json.dumps(GOOD) + "\n")
    capsys.readouterr()
    assert main(["alert", "import", str(f), "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["imported"] == 1 and out["errors"][0]["line"] == 1


# -- V3-m1 ------------------------------------------------------------------------------------
def test_concatenated_pretty_json_objects(tmp_path):
    """hayabusa -t json writes indented objects one after another, not an array."""
    recs = [{"Timestamp": "2026-03-02T08:00:00Z", "RuleTitle": f"Rule {i}", "Level": "high", "Computer": "h", "Details": {"User": "u"}} for i in range(3)]
    f = tmp_path / "h.json"
    f.write_text("\n".join(json.dumps(r, indent=4) for r in recs) + "\n")
    r = parse_file(f)
    assert [a.title for a in r.alerts] == ["Rule 0", "Rule 1", "Rule 2"] and not r.errors
    assert r.alerts[1].line == 1 + json.dumps(recs[0], indent=4).count("\n") + 1
    (tmp_path / "bad.json").write_text(json.dumps(recs[0], indent=2) + "\n{ broken\n")
    bad = parse_file(tmp_path / "bad.json")
    assert len(bad.alerts) == 1 and bad.errors and bad.errors[0][0] > 1


# -- V3-m2 ------------------------------------------------------------------------------------
def test_numeric_levels_need_a_scale(ws, tmp_path):
    assert norm_level(12) == "unknown" and norm_level("12") == "unknown" and norm_level("7.5") == "unknown"
    assert [norm_level(v, scale="0-15") for v in (12, "12", 3, 15)] == ["high", "high", "low", "critical"]
    assert [norm_level(v, scale="1-5") for v in (1, 2, 3, 4, 5)] == ["informational", "low", "medium", "high", "critical"]
    assert norm_level("7.5", scale="0-10") == "high"
    f = tmp_path / "lvl.ndjson"
    f.write_text("".join(json.dumps({**GOOD, "title": f"t{v}", "severity": v}) + "\n" for v in (12, "12", "7.5")))
    kept = ws.import_alerts(f, actor="lead", min_level="high", dry_run=True)
    assert kept.filtered == 0 and kept.unknown_level == 3  # unknown levels are kept and counted, not dropped
    scaled = ws.import_alerts(f, actor="lead", min_level="high", dry_run=True, level_scale="0-15")
    assert scaled.filtered == 1  # 7.5 of 15 is medium


# -- V3-m5 ------------------------------------------------------------------------------------
def test_duplicates_in_file_vs_already_imported(ws, tmp_path):
    f = tmp_path / "d.ndjson"
    f.write_text((json.dumps(GOOD) + "\n") * 3)
    dry = ws.import_alerts(f, actor="lead", dry_run=True)
    assert (dry.duplicates_in_file, dry.already_imported) == (2, 0)
    ws.import_alerts(f, actor="lead")
    again = ws.import_alerts(f, actor="lead")
    assert (again.duplicates_in_file, again.already_imported, again.imported) == (2, 1, 0)


# -- V3-m7 ------------------------------------------------------------------------------------
def test_markdown_report_escapes_level_and_links(ws, tmp_path):
    from incman.report import build_report, to_markdown

    f = tmp_path / "x.ndjson"
    f.write_text(json.dumps({**GOOD, "title": "see [here](http://evil.example) >x", "severity": "x|<b>y</b>"}) + "\n")
    cid = ws.import_alerts(f, actor="lead").opened[0]
    md = to_markdown(build_report(ws, cid))
    assert "<b>" not in md and "](http" not in md and "x\\|" in md


# -- N3 ---------------------------------------------------------------------------------------
def test_case_titles_do_not_freeze_alert_counts(ws, tmp_path):
    f = tmp_path / "t.ndjson"
    f.write_text(json.dumps(GOOD) + "\n")
    cid = ws.import_alerts(f, actor="lead", group_by="host").opened[0]
    assert ws.view(cid).state.title == "h2.example"


# -- N4 ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("value", [1767225600, 1767225600000, 1767225600000000, 1767225600000000000, "1767225600000000"])
def test_epoch_units(value):
    assert parse_time(value)[0] == 1767225600000


def test_time_range():
    for bad in (float("inf"), float("nan"), -1, "1969-12-31T23:59:59Z", "2101-01-01T00:00:00Z"):
        with pytest.raises(AlertError):
            parse_time(bad)
