"""v0.3 alert parsing: Chainsaw, Hayabusa, generic JSON/NDJSON/CSV (synthetic fixtures)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from incman.alerts.parse import AlertError, norm_level, parse_file, parse_mapping, parse_time

FIX = Path(__file__).parent / "fixtures" / "alerts"


def test_chainsaw_jsonl():
    r = parse_file(FIX / "chainsaw-synthetic.jsonl")
    assert (r.records, len(r.alerts), r.errors, r.formats) == (3, 3, [], {"chainsaw": 3})
    a = r.alerts[0]
    assert a.title == "Example Credential Dump Pattern" and a.level == "high"
    assert a.host == "ws01.corp.example" and a.user == "alice"
    assert a.ref == "channel=Security event_id=4656 record_id=1001 file=host1.evtx"
    assert a.time_ms == parse_time("2026-03-01T10:00:00.123Z")[0] + 0  # 9 fractional digits cut to microseconds
    assert a.tags == ("attack.credential-access", "attack.t1003")


def test_chainsaw_json_array_with_aggregate():
    r = parse_file(FIX / "chainsaw-synthetic.json")
    assert len(r.alerts) == 3 and not r.errors
    agg = r.alerts[2]
    assert agg.title == "Example Many Failed Logons" and "documents=2" in agg.ref


def test_hayabusa_jsonl_and_csv():
    r = parse_file(FIX / "hayabusa-synthetic.jsonl")
    assert r.formats == {"hayabusa": 3}
    assert [a.level for a in r.alerts] == ["high", "medium", "informational"]
    assert r.alerts[0].user == "mallory" and r.alerts[0].ref == "channel=Sec event_id=1102 record_id=5001"
    c = parse_file(FIX / "hayabusa-synthetic.csv")
    assert c.formats == {"hayabusa": 2} and not c.errors
    assert c.alerts[0].user == "mallory"
    # "+09:00" offset: 17:00 local is 08:00 UTC, the same instant as the JSONL record (to the ms)
    assert c.alerts[0].time_ms == r.alerts[0].time_ms
    assert c.alerts[1].level == "critical"


def test_generic_ndjson_with_bad_lines():
    r = parse_file(FIX / "generic-ecs.ndjson")
    assert r.records == 5 and len(r.alerts) == 3
    assert [line for line, _ in r.errors] == [4, 5]
    assert "invalid JSON" in r.errors[0][1] and "no title field" in r.errors[1][1]
    first, second, third = r.alerts
    # numeric severity without --level-scale is "unknown" (review V3-m2); words map directly
    assert first.title == "Example Impossible Travel" and first.level == "unknown" and first.host == "vpn.corp.example"
    assert second.time_ms == 1772499660000 and second.level == "high"
    assert third.time_assumed_utc and third.level == "unknown"
    with pytest.raises(AlertError, match=":4: invalid JSON"):
        parse_file(FIX / "generic-ecs.ndjson", strict=True)


def test_generic_object_with_list_and_mapping():
    with_map = parse_file(FIX / "generic-custom.json", mapping=parse_mapping(["title=detector", "time=when", "host=box", "level=sev"]))
    assert len(with_map.alerts) == 2 and with_map.alerts[0].level == "critical"
    assert with_map.alerts[0].time_ms == parse_time("2026-03-04T07:00:00Z")[0]
    without = parse_file(FIX / "generic-custom.json")
    assert len(without.alerts) == 0 and len(without.errors) == 2
    with pytest.raises(AlertError):
        parse_mapping(["nope=x"])


def test_same_record_same_fingerprint(tmp_path):
    line = (FIX / "chainsaw-synthetic.jsonl").read_text().splitlines()[0]
    p = tmp_path / "dup.jsonl"
    p.write_text(line + "\n" + line + "\n")
    a, b = parse_file(p).alerts
    assert a.fingerprint == b.fingerprint


def test_json_size_limit(tmp_path):
    p = tmp_path / "big.json"
    p.write_text(json.dumps([{"title": "x" * 100}] * 50))
    with pytest.raises(AlertError, match="NDJSON"):
        parse_file(p, max_json_bytes=1000)


def test_empty_and_garbage(tmp_path):
    (tmp_path / "empty.json").write_text("   \n")
    assert parse_file(tmp_path / "empty.json").records == 0
    (tmp_path / "g.txt").write_text("hello\n")
    with pytest.raises(AlertError, match="not JSON, NDJSON or CSV"):
        parse_file(tmp_path / "g.txt")


@pytest.mark.parametrize(
    ("text", "ms"),
    [
        ("2026-01-01T00:00:00Z", 1767225600000),
        ("2026-01-01T09:00:00+09:00", 1767225600000),
        ("2026-01-01 09:00:00.000 +0900", 1767225600000),
        ("2026-01-01T00:00:00.123456789Z", 1767225600123),
        (1767225600, 1767225600000),
        (1767225600000, 1767225600000),
        ("1767225600", 1767225600000),
    ],
)
def test_parse_time(text, ms):
    assert parse_time(text)[0] == ms


def test_parse_time_rejects():
    for bad in ("yesterday", "2026-13-01T00:00:00Z", True, {"a": 1}):
        with pytest.raises(AlertError):
            parse_time(bad)


def test_levels():
    assert [norm_level(x) for x in ("crit", "MED", "info", None, 0, 3, 90, "weird")] == [
        "critical", "medium", "informational", "unknown", "unknown", "unknown", "unknown", "weird"
    ]
    assert [norm_level(x, "1-5") for x in (1, 3, 5)] == ["informational", "medium", "critical"]
    assert norm_level(90, "0-100") == "critical"
