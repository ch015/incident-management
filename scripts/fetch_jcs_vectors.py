"""Download the RFC 8785 reference test data and RFC text, and check SHA-256 sums.

Network step, kept apart from the test suite (tests never download).
Usage: uv run python scripts/fetch_jcs_vectors.py [--timeout SECONDS]

Files go to tests/vectors/jcs/downloaded/ (git-ignored). A file whose hash
differs from tests/vectors/jcs/SHA256SUMS is deleted and the script fails.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUMS = ROOT / "tests" / "vectors" / "jcs" / "SHA256SUMS"
DEST = ROOT / "tests" / "vectors" / "jcs" / "downloaded"
COMMIT = "32a48195b9b20fe67b1795e39e4509f14d860b45"
BASE = f"https://raw.githubusercontent.com/cyberphone/json-canonicalization/{COMMIT}/"
MAX_BYTES = 1_000_000


def expected() -> dict[str, str]:
    out = {}
    for line in SUMS.read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            digest, name = line.split(maxsplit=1)
            out[name] = digest
    return out


RFC_URL = "https://www.rfc-editor.org/rfc/rfc8785.txt"


def url_for(name: str) -> str:
    if name == "rfc8785.txt":
        return RFC_URL
    return BASE + (name if name == "LICENSE" else f"testdata/{name}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--timeout", type=float, default=30.0, help="per-file timeout in seconds (default 30)")
    args = parser.parse_args()
    failures = 0
    for name, digest in expected().items():
        target = DEST / name
        target.parent.mkdir(parents=True, exist_ok=True)
        url = url_for(name)
        with urllib.request.urlopen(url, timeout=args.timeout) as resp:  # noqa: S310 (fixed https URL)
            data = resp.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            print(f"FAIL {name}: larger than {MAX_BYTES} bytes", file=sys.stderr)
            failures += 1
            continue
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            print(f"FAIL {name}: sha256 {actual} != {digest}", file=sys.stderr)
            target.unlink(missing_ok=True)
            failures += 1
            continue
        target.write_bytes(data)
        print(f"ok   {name}")
    if failures:
        print(f"{failures} file(s) failed verification", file=sys.stderr)
        return 1
    print(f"all files verified into {DEST.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
