import json
import unicodedata
from pathlib import Path

import pytest
import rfc8785
from hypothesis import given
from hypothesis import strategies as st

from incman.core.canon import MAX_SAFE_INTEGER, CanonicalizationError, canonical_bytes, normalize

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "jcs" / "own_vectors.json").read_text(encoding="utf-8"))["vectors"]


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_own_jcs_vectors(vector):
    assert rfc8785.dumps(json.loads(vector["input"])) == vector["expected"].encode("utf-8")
    assert canonical_bytes(json.loads(vector["input"])) == vector["expected"].encode("utf-8")


def test_nfc_normalisation_of_values_and_keys():
    decomposed = "é"
    out = normalize({decomposed: decomposed})
    assert out == {"é": "é"}
    assert canonical_bytes({decomposed: 1}) == canonical_bytes({"é": 1})


def test_keys_colliding_after_nfc_are_rejected():
    with pytest.raises(CanonicalizationError, match="duplicate key"):
        normalize({"é": 1, "é": 2})


def test_null_members_are_dropped_so_null_equals_missing():
    assert canonical_bytes({"a": 1, "b": None}) == canonical_bytes({"a": 1})


@pytest.mark.parametrize(
    "value",
    [1.5, {"x": 0.0}, [1, None], MAX_SAFE_INTEGER + 1, -MAX_SAFE_INTEGER - 1, {1: "a"}, b"bytes", None, {"s": {1, 2}}],
)
def test_values_outside_the_subset_are_rejected(value):
    with pytest.raises(CanonicalizationError):
        canonical_bytes(value)


def test_bool_is_not_treated_as_int():
    assert canonical_bytes([True, 1]) == b"[true,1]"


json_values = st.recursive(
    st.one_of(st.booleans(), st.integers(-MAX_SAFE_INTEGER, MAX_SAFE_INTEGER), st.text(max_size=12)),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=6), children, max_size=4),
    max_leaves=20,
)


@given(json_values)
def test_canonical_form_is_a_fixed_point(value):
    try:
        first = canonical_bytes(value)
    except CanonicalizationError:
        return  # e.g. keys colliding after NFC
    assert canonical_bytes(json.loads(first)) == first
    # Output is valid UTF-8 and already NFC.
    text = first.decode("utf-8")
    assert unicodedata.normalize("NFC", text) == text


# IMPL-REVIEW I-m11: integer edge cases on the project path (canonical_bytes).
@pytest.mark.parametrize(
    "value,expected",
    [(0, b"0"), (-0, b"0"), (MAX_SAFE_INTEGER, b"9007199254740991"), (-MAX_SAFE_INTEGER, b"-9007199254740991"), (10**15, b"1000000000000000")],
)
def test_integer_serialisation_on_the_project_path(value, expected):
    assert canonical_bytes(value) == expected


@pytest.mark.parametrize("value", [2**53, -(2**53), 2**68])
def test_integers_that_need_float_rounding_are_refused(value):
    # JCS would print 2**68 as 295147905179352830000 (rounded); the project refuses instead.
    with pytest.raises(CanonicalizationError):
        canonical_bytes(value)


# -- v0.3 fast path ------------------------------------------------------------------------
from hypothesis import given as _given, settings as _settings, strategies as _st  # noqa: E402

_ANY_TEXT = _st.text(alphabet=_st.characters(blacklist_categories=("Cs",)), max_size=12) | _st.sampled_from(
    ["", "￿", "\U0001f600", "a b", "\x7f", "\x00\x1f", "한글", "é", "\U00010000z", "퟿"]
)
_VALUES = _st.recursive(
    _st.booleans() | _st.integers(min_value=-(2**53) + 1, max_value=2**53 - 1) | _ANY_TEXT,
    lambda inner: _st.lists(inner, max_size=4) | _st.dictionaries(_ANY_TEXT, inner, max_size=4),
    max_leaves=15,
)


@_settings(max_examples=1500, deadline=None)
@_given(_VALUES)
def test_fast_path_equals_rfc8785(value):
    """canonical_bytes (fast path or fallback) == rfc8785.dumps of the normalised value."""
    import rfc8785

    from incman.core.canon import CanonicalizationError, canonical_bytes, normalize

    try:
        norm = normalize(value)
    except CanonicalizationError:
        return
    assert canonical_bytes(value) == rfc8785.dumps(norm)


def test_fast_path_key_order_above_bmp():
    """U+E000.. sorts after astral characters in UTF-16 but before them by code point."""
    import rfc8785

    from incman.core.canon import canonical_bytes

    value = {"": 1, "\U0001f600": 2, "a": 3}
    assert canonical_bytes(value) == rfc8785.dumps(value)
    assert canonical_bytes(value).index("\U0001f600".encode()) < canonical_bytes(value).index("".encode())
