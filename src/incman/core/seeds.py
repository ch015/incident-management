"""Seed hierarchy (DESIGN.md §9.2).

``derive_seed(run_seed, component)`` = first 8 bytes (big-endian) of
SHA-256(str(run_seed) UTF-8 || 0x00 || component UTF-8). The 0x00 separator
keeps ("1", "2x") and ("12", "x") apart.
"""

from __future__ import annotations

import hashlib
import random


def derive_seed(run_seed: int | str, component: str) -> int:
    digest = hashlib.sha256(str(run_seed).encode("utf-8") + b"\x00" + component.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def component_rng(run_seed: int | str, component: str) -> random.Random:
    return random.Random(derive_seed(run_seed, component))
