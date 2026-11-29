"""Canonical JSON for hashing (DESIGN.md §8.2).

Values are first normalised under the project's restrictions, then serialised
with RFC 8785 (JSON Canonicalization Scheme) via the ``rfc8785`` package:

* no floating point numbers (times are integer epoch milliseconds);
* integers must fit the IEEE-754 safe range, because JCS serialises numbers
  as doubles and larger integers would lose precision;
* strings and object keys are normalised to Unicode NFC before storage;
* ``None`` object members are dropped, so a null field and a missing field
  hash the same; ``None`` inside arrays is rejected because it cannot be
  dropped without changing positions;
* object keys must be strings, and two keys that become equal after NFC are
  rejected.
"""

from __future__ import annotations

import hashlib
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any

import rfc8785

MAX_SAFE_INTEGER = 2**53 - 1


class CanonicalizationError(ValueError):
    """Raised when a value falls outside the canonical subset."""


def normalize(value: Any, path: str = "$") -> Any:
    """Return a copy of ``value`` restricted to the canonical subset."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise CanonicalizationError(f"{path}: integer outside the safe range")
        return value
    if isinstance(value, float):
        raise CanonicalizationError(f"{path}: floating point numbers are not allowed")
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"{path}: object keys must be strings")
            nkey = unicodedata.normalize("NFC", key)
            if nkey in out:
                raise CanonicalizationError(f"{path}: duplicate key after NFC: {nkey!r}")
            if item is None:
                continue
            out[nkey] = normalize(item, f"{path}.{nkey}")
        return out
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        items = []
        for index, item in enumerate(value):
            if item is None:
                raise CanonicalizationError(f"{path}[{index}]: null is not allowed in arrays")
            items.append(normalize(item, f"{path}[{index}]"))
        return items
    if value is None:
        raise CanonicalizationError(f"{path}: top-level null is not allowed")
    raise CanonicalizationError(f"{path}: unsupported type {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    """Normalise ``value`` and serialise it with RFC 8785."""
    return rfc8785.dumps(normalize(value))


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
