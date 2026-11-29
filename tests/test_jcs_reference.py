"""RFC 8785 reference vectors (DESIGN.md §8.2, v0.1 DoD).

The data is third-party and is not committed. ``scripts/fetch_jcs_vectors.py``
downloads it and checks SHA-256 sums; without it these tests are skipped.
"""

import hashlib
import json
from pathlib import Path

import pytest
import rfc8785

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
