"""Review v0.3: V3-m8, N1, N2, V3-m11 (commands in the docs match the tool)."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).parent.parent


def test_docs_commands():
    readme = (ROOT / "README.md").read_text()
    for line in readme.splitlines():
        if "hayabusa dfir-timeline" in line:
            assert " -w" in line, line  # without it Hayabusa opens an interactive wizard
    assert "incman evidence transfer IR-2026-0001 E003" in readme  # memory.raw is the third evidence item
    assert "lead 2명" in readme
    assert "fact set" not in (ROOT / "src/incman/playbooks/README.md").read_text()
    assert re.search(r"incman fact CASE", (ROOT / "src/incman/playbooks/README.md").read_text())
