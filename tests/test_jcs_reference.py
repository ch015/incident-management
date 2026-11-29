"""RFC 8785 reference vectors (DESIGN.md §8.2, v0.1 DoD).

The data is third-party and is not committed. ``scripts/fetch_jcs_vectors.py``
downloads it and checks SHA-256 sums; without it these tests are skipped.
"""

import hashlib
import json
import math
import re
import struct
from pathlib import Path

import pytest
import rfc8785

from incman.core.canon import MAX_SAFE_INTEGER, CanonicalizationError, canonical_bytes, normalize

ROOT = Path(__file__).parent / "vectors" / "jcs"
DOWNLOADED = ROOT / "downloaded"
NAMES = ["arrays", "french", "structures", "unicode", "values", "weird"]

pytestmark = pytest.mark.reference_vectors


def _sums() -> dict[str, str]:
    out = {}
    for line in (ROOT / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            digest, name = line.split(maxsplit=1)
            out[name] = digest
    return out


def _load(rel: str) -> bytes:
    path = DOWNLOADED / rel
    if not path.exists():
        pytest.skip("reference vectors not downloaded; run: uv run python scripts/fetch_jcs_vectors.py")
    data = path.read_bytes()
    assert hashlib.sha256(data).hexdigest() == _sums()[rel], f"{rel} does not match SHA256SUMS"
    return data


@pytest.mark.parametrize("name", NAMES)
def test_reference_vector(name):
    source = _load(f"input/{name}.json")
    expected = _load(f"output/{name}.json")
    assert rfc8785.dumps(json.loads(source)) == expected.rstrip(b"\n")


@pytest.mark.parametrize("name", NAMES)
def test_reference_vector_on_the_project_path(name):
    """IMPL-REVIEW I-m11: run canonical_bytes too, where the input is inside the project subset."""
    value = json.loads(_load(f"input/{name}.json"))
    expected = _load(f"output/{name}.json").rstrip(b"\n")
    try:
        inside = normalize(value) == value
    except CanonicalizationError:
        inside = False
    if not inside:
        pytest.skip(f"{name}.json uses floats, nulls in arrays or non-NFC text, which the project refuses or rewrites")
    assert canonical_bytes(value) == expected


_ROW = re.compile(r"^\s*\|\s*([0-9a-f]{16})\s*\|\s*(\S*)\s*\|")


def _appendix_b():
    text = _load("rfc8785.txt").decode("utf-8")
    section = text.split("Appendix B.", 2)[2].split("Appendix C.", 1)[0]
    rows = [m.groups() for line in section.splitlines() if (m := _ROW.match(line))]
    assert len(rows) >= 20
    return rows


def test_rfc8785_appendix_b_number_samples():
    """DESIGN.md §8.2: RFC 8785 Appendix B on the raw JCS layer and, for integers, the project path."""
    for hex_value, expected in _appendix_b():
        number = struct.unpack(">d", bytes.fromhex(hex_value))[0]
        if not expected:  # NaN and Infinity are not representable in JSON
            assert not math.isfinite(number)
            with pytest.raises(Exception):
                rfc8785.dumps(number)
            continue
        assert rfc8785.dumps(number) == expected.encode(), hex_value
        if number.is_integer():
            as_int = int(number)
            if abs(as_int) <= MAX_SAFE_INTEGER:
                assert canonical_bytes(as_int) == expected.encode()
            else:
                with pytest.raises(CanonicalizationError):
                    canonical_bytes(as_int)
