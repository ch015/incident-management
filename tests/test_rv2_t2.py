"""Review v0.2: V-m13 (skip approval can be refused)."""

from __future__ import annotations

import json
from pathlib import Path

from incman.sim.scenario import generate_variant, load_all
from incman.sim.t2 import T2Params, run_t2

ROOT = Path(__file__).resolve().parents[1]


def test_refused_skips_force_completion_and_default_still_skips():
    t = next(t for t in load_all(ROOT) if t.family == "s02-ransomware-fileserver")
    v = json.loads(generate_variant(t, 2).to_json())
    always = run_t2(v, "C1-hard", 0, t.playbook, T2Params(p_forget=0.5, p_heed=0.0))
    assert any(e.type == "step_skipped" for e in always.events)
    never = run_t2(v, "C1-hard", 0, t.playbook, T2Params(p_forget=0.5, p_heed=0.0, p_skip_approved=0.0))
    assert not any(e.type == "step_skipped" for e in never.events)
    assert any(e.type == "skip_refused" or (e.type == "note_added" and "refused" in e.payload["text"]) for e in never.events)
