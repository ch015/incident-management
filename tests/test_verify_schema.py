"""Regression tests for IMPL-REVIEW I-M3: the verifier checks body field types."""

import pytest
from hypothesis import given
from hypothesis import strategies as st

from incman.core.anchor import HmacSigner
from incman.core.canon import canonical_bytes
from incman.core.event import BODY_FIELDS, Event, genesis_hash, hash_body
from incman.core.store import RawRecord
from incman.core.verify import verify_records

from .conftest import T0


def body(**over):
    b = {
        "seq": 0,
        "case_id": "c",
        "type": "x",
        "actor": "a",
        "event_time": T0,
        "record_time": T0,
        "payload": {},
        "prev_hash": genesis_hash("c"),
    }
    b.update(over)
    return b


def rec(b, seq=0):
    return RawRecord("c", seq, canonical_bytes(b).decode(), hash_body(b), None)


@pytest.mark.parametrize(
    "over",
    [
        {"event_time": "late"},
        {"event_time": "a", "record_time": "b"},
        {"payload": "notadict"},
        {"seq": True},
        {"record_time": -1},
        {"actor": ""},
        {"type": 3},
        {"prev_hash": "zz"},
        {"case_id": ["c"]},
    ],
)
def test_wrong_types_are_malformed_not_ok_or_crash(over):
    report = verify_records("c", [rec(body(**over))])
    assert not report.ok
    assert "malformed" in {f.code for f in report.findings}


def test_valid_body_still_ok():
    assert verify_records("c", [rec(body())]).ok


def test_event_from_body_rejects_malformed():
    with pytest.raises(ValueError):
        Event.from_body(body(payload="x"), "0" * 64)


scalars = st.one_of(st.booleans(), st.integers(-(2**53) + 1, 2**53 - 1), st.text(max_size=8))
values = st.recursive(scalars, lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=4), c, max_size=3), max_leaves=8)


@given(st.fixed_dictionaries({k: values for k in BODY_FIELDS}), st.text(max_size=70), st.none() | st.text(max_size=70))
def test_fuzzed_bodies_never_crash_the_verifier(b, stored_hash, mac):
    try:
        text = canonical_bytes(b).decode()
    except ValueError:
        return
    report = verify_records("c", [RawRecord("c", 0, text, stored_hash, mac)], signer=HmacSigner(bytes(32)))
    assert isinstance(report.ok, bool)
