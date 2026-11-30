"""Review v0.2: V-m9 (token estimate margin), V-m10 (cache-only provider), V-m11 (deadline per tool), V-m12 (timeline minute bounds)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from incman.core.canon import canonical_bytes
from incman.llm.provider import ProviderError, estimate_tokens
from incman.llm.responder import run_llm
from incman.sim.experiment import run
from incman.sim.scenario import generate_variant, load_all

ROOT = Path(__file__).resolve().parents[1]
T = {t.family: t for t in load_all(ROOT)}


def test_token_estimate_has_a_margin_and_fixed_overhead():
    from incman.llm import provider

    req = {"model": "m", "max_tokens": 10, "messages": [{"role": "user", "content": "x" * 3000}]}
    rough = len(canonical_bytes(req)) / 3
    assert estimate_tokens(req) >= 1.5 * rough + provider.TOOL_OVERHEAD_TOKENS


def test_cache_only_provider_rescoring_without_real_provider(tmp_path, monkeypatch):
    monkeypatch.delenv("INCMAN_LLM_ENABLE", raising=False)
    base = (ROOT / "experiments" / "t3a-pilot.yaml").read_text(encoding="utf-8")
    first = tmp_path / "a.yaml"
    first.write_text(base + f"cache_dir: {tmp_path / 'cache'}\n", encoding="utf-8")
    run(first, tmp_path / "o1", root=ROOT)
    second = tmp_path / "b.yaml"
    second.write_text(base.replace("provider: fixture", "provider: cache") + f"cache_dir: {tmp_path / 'cache'}\n", encoding="utf-8")
    res = run(second, tmp_path / "o2", root=ROOT)
    assert res["runs"] == 12
    assert (tmp_path / "o1" / "summary.json").read_text(encoding="utf-8").replace('"fixture"', '"cache"') == (tmp_path / "o2" / "summary.json").read_text(encoding="utf-8")


def test_cache_only_provider_errors_on_a_miss(tmp_path):
    from incman.llm.provider import CacheOnlyProvider

    with pytest.raises(ProviderError):
        CacheOnlyProvider(tmp_path / "empty").complete({"model": "m", "messages": []})


class _Scripted:
    name = "test"

    def __init__(self, batches):
        self.batches = list(batches)

    def complete(self, request):
        tools = self.batches.pop(0) if self.batches else [("close_case", {"summary": "x", "confirm": True})]
        return {"content": [{"type": "tool_use", "id": f"t{i}", "name": n, "input": a} for i, (n, a) in enumerate(tools)], "stop_reason": "tool_use", "usage": {}}


def _v():
    return json.loads(generate_variant(T["s08-lost-laptop"], 5).to_json())  # t_max 480 min


def test_no_event_is_recorded_after_the_deadline_within_one_response():
    t = T["s08-lost-laptop"]
    batch = [("wait", {"minutes": 120})] * 5 + [("move_to_phase", {"phase": "triage"})]
    r = run_llm(_v(), "C1-soft", 0, t.playbook, t.matchers, _Scripted([batch]), model="x", root=ROOT)
    deadline = r.trace["t_a"] + _v()["t_max_ms"]
    assert all(e.record_time <= deadline for e in r.events)
    assert not any(e.type == "phase_changed" for e in r.events)
    assert r.ended_by == "t_max"


def test_timeline_minute_out_of_range_is_refused():
    t = T["s08-lost-laptop"]
    batch = [("add_timeline_entry", {"text": "before start", "minute": -5}), ("add_timeline_entry", {"text": "ok", "minute": 1})]
    r = run_llm(_v(), "B1", 0, t.playbook, t.matchers, _Scripted([batch]), model="x", root=ROOT)
    entries = [e for e in r.events if e.type == "manual_timeline_entry"]
    assert [e.payload["text"] for e in entries] == ["ok"]
