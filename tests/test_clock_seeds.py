import hashlib

import pytest

from incman.core.clock import ClockError, VirtualClock
from incman.core.seeds import component_rng, derive_seed


def test_clock_moves_forward_only():
    c = VirtualClock(1000)
    assert c.advance(5) == 1005
    assert c.advance_to(2000) == 2000
    with pytest.raises(ClockError):
        c.advance_to(1999)
    with pytest.raises(ClockError):
        c.advance(-1)
    with pytest.raises(ClockError):
        VirtualClock(-1)


def test_seed_derivation_is_pinned():
    # Regression pin: changing the derivation would silently change every run.
    assert derive_seed(7, "responder") == derive_seed("7", "responder")
    expected = int.from_bytes(hashlib.sha256(b"7\x00responder").digest()[:8], "big")
    assert derive_seed(7, "responder") == expected == 0xAD64B5057F8D48C2
    assert derive_seed(1, "2x") != derive_seed(12, "x")
    assert component_rng(7, "a").random() == component_rng(7, "a").random()
    assert component_rng(7, "a").random() != component_rng(7, "b").random()
