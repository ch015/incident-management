import hashlib
import sqlite3

import pytest
import rfc8785

from incman.core.anchor import HeadAnchorSink, HmacSigner, read_anchors
from incman.core.event import genesis_hash
from incman.core.store import EventStore, StoreError, export_jsonl
from incman.core.verify import verify_records

from .conftest import T0


def fill(store, n=5, case_id="c1"):
    return [store.append(case_id, "note_added", "a1", {"text": f"n{i}"}, record_time=T0 + i) for i in range(n)]


def test_hash_is_sha256_of_jcs_body(store):
    e = fill(store, 1)[0]
    body = {
        "seq": 0,
        "case_id": "c1",
        "type": "note_added",
        "actor": "a1",
        "event_time": T0,
        "record_time": T0,
        "payload": {"text": "n0"},
        "prev_hash": genesis_hash("c1"),
    }
    assert e.hash == hashlib.sha256(rfc8785.dumps(body)).hexdigest()


def test_chain_links_and_genesis(store):
    events = fill(store)
    assert events[0].prev_hash == genesis_hash("c1")
    for prev, cur in zip(events, events[1:]):
        assert cur.prev_hash == prev.hash and cur.seq == prev.seq + 1
    assert genesis_hash("c1") != genesis_hash("c2")
    assert verify_records("c1", store.raw_records("c1")).ok


def test_cases_have_independent_chains(store):
    fill(store, 3, "c1")
    fill(store, 2, "c2")
    assert [e.seq for e in store.events("c2")] == [0, 1]
    assert store.case_ids() == ["c1", "c2"]


@pytest.mark.parametrize("sql", ["UPDATE events SET body = 'x'", "DELETE FROM events"])
def test_store_rejects_update_and_delete(store, sql):
    fill(store, 2)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        store._db.execute(sql)


def test_time_rules(store):
    store.append("c1", "x", "a1", {}, record_time=T0 + 10)
    with pytest.raises(StoreError):
        store.append("c1", "x", "a1", {}, record_time=T0 + 5)
    with pytest.raises(StoreError):
        store.append("c1", "x", "a1", {}, record_time=T0 + 20, event_time=T0 + 21)
    e = store.append("c1", "x", "a1", {}, record_time=T0 + 20, event_time=T0)
    assert (e.event_time, e.record_time) == (T0, T0 + 20)


def test_reopened_store_continues_chain(tmp_path):
    path = tmp_path / "s.sqlite"
    with EventStore(path) as s:
        fill(s, 3)
    with EventStore(path) as s:
        e = s.append("c1", "x", "a1", {}, record_time=T0 + 99)
        assert e.seq == 3
        assert verify_records("c1", s.raw_records("c1")).ok


def test_export_is_canonical_jsonl(store):
    fill(store, 2)
    lines = export_jsonl(store.events("c1")).splitlines()
    assert len(lines) == 2 and all(line.startswith(b'{"actor":"a1"') for line in lines)


def test_head_anchor_interval_and_checkpoint(tmp_path, store):
    sink = HeadAnchorSink(tmp_path / "a.jsonl", interval=2)
    store.add_observer(sink)
    events = fill(store, 5)
    sink.checkpoint(events[-1])
    sink.checkpoint(events[-1])  # idempotent
    anchors = read_anchors(tmp_path / "a.jsonl", "c1")
    assert [(a.seq, a.count) for a in anchors] == [(1, 2), (3, 4), (4, 5)]
    assert all(a.hash == events[a.seq].hash for a in anchors)


def test_hmac_column(store):
    signer = HmacSigner(b"k" * 32)
    with EventStore(":memory:", mac=signer) as s:
        events = fill(s, 3)
        assert all(signer.check("c1", e.seq, e.hash, e.mac) for e in events)
        assert verify_records("c1", s.raw_records("c1"), signer=signer).ok
        assert not verify_records("c1", s.raw_records("c1"), signer=HmacSigner(b"x" * 32)).ok
    # A store written without a key fails the MAC check.
    fill(store, 1)
    report = verify_records("c1", store.raw_records("c1"), signer=signer)
    assert [f.code for f in report.findings] == ["mac_missing"]
