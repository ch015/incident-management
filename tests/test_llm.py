"""T3a pipeline: fixture replay, cache, budget caps, opt-in gate (DESIGN.md §7.3). Offline."""

from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from incman.cli import main
from incman.llm.provider import Budget, BudgetedProvider, BudgetExceeded, CachingProvider, FixtureMiss, FixtureProvider, ProviderError, RecordingProvider
from incman.llm.real import AnthropicProvider
from incman.llm.responder import run_llm, tools_for
from incman.llm.scripted import ScriptedPolicy, parse_playbook
from incman.playbook.render import render
from incman.sim.experiment import run
from incman.sim.scenario import generate_variant, load_all

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "llm" / "t3a-scripted.jsonl"
T = {t.family: t for t in load_all(ROOT)}


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


def _v(family="s01-phishing-mailbox", i=5):
    return json.loads(generate_variant(T[family], i).to_json())


def test_fixture_replay_reproduces_the_recorded_run(no_network):
    t = T["s01-phishing-mailbox"]
    rec = RecordingProvider(ScriptedPolicy())
    a = run_llm(_v(), "C1-soft", 0, t.playbook, t.matchers, rec, model="scripted-stand-in", root=ROOT)
    b = run_llm(_v(), "C1-soft", 0, t.playbook, t.matchers, FixtureProvider(FIXTURES), model="scripted-stand-in", root=ROOT)
    assert [e.hash for e in a.events] == [e.hash for e in b.events]
    assert b.ended_by == "closed" and any(e.type == "gate_warning" for e in b.events)


def test_a_changed_request_misses_the_fixture(no_network):
    t = T["s01-phishing-mailbox"]
    with pytest.raises(FixtureMiss):
        run_llm(_v(), "C1-soft", 0, t.playbook, t.matchers, FixtureProvider(FIXTURES), model="another-model", root=ROOT)


def test_budget_caps_stop_before_the_call():
    t = T["s01-phishing-mailbox"]
    calls = Budget(max_calls=3, max_input_tokens=10**9, max_output_tokens=10**9, max_cost_usd=100, input_usd_per_mtok=1, output_usd_per_mtok=1)
    with pytest.raises(BudgetExceeded, match="call cap"):
        run_llm(_v(), "B1", 0, t.playbook, t.matchers, BudgetedProvider(FixtureProvider(FIXTURES), calls), model="scripted-stand-in", root=ROOT)
    assert calls.calls == 3
    cost = Budget(max_calls=100, max_input_tokens=10**9, max_output_tokens=10**9, max_cost_usd=0.001, input_usd_per_mtok=2.0, output_usd_per_mtok=10.0)
    with pytest.raises(BudgetExceeded, match="cost cap"):
        run_llm(_v(), "B1", 0, t.playbook, t.matchers, BudgetedProvider(FixtureProvider(FIXTURES), cost), model="scripted-stand-in", root=ROOT)
    assert cost.calls == 0  # refused on the worst-case estimate before any call


def test_cache_serves_the_second_run(tmp_path):
    t = T["s08-lost-laptop"]
    cache = CachingProvider(FixtureProvider(FIXTURES), tmp_path / "cache")
    run_llm(_v("s08-lost-laptop"), "C2", 0, t.playbook, t.matchers, cache, model="scripted-stand-in", root=ROOT)
    first_misses = cache.misses
    run_llm(_v("s08-lost-laptop"), "C2", 0, t.playbook, t.matchers, cache, model="scripted-stand-in", root=ROOT)
    assert cache.misses == first_misses and cache.hits == first_misses


def test_real_provider_is_off_by_default(monkeypatch):
    monkeypatch.delenv("INCMAN_LLM_ENABLE", raising=False)
    with pytest.raises(ProviderError, match="off"):
        AnthropicProvider()
    monkeypatch.setenv("INCMAN_LLM_ENABLE", "1")
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(ProviderError, match="ANTHROPIC_API_KEY"):
        AnthropicProvider()


def test_cli_refuses_a_real_provider_without_the_flag(tmp_path, capsys):
    cfg = (ROOT / "experiments" / "t3a-pilot.yaml").read_text(encoding="utf-8").replace("provider: fixture", "provider: anthropic")
    path = tmp_path / "real.yaml"
    path.write_text(cfg, encoding="utf-8")
    assert main(["experiment", "run", str(path), "--out", str(tmp_path / "o"), "--root", str(ROOT)]) == 2
    assert "allow-real-llm" in capsys.readouterr().err


def test_pilot_experiment_replays_offline_and_says_no_real_results(tmp_path, no_network):
    result = run(ROOT / "experiments" / "t3a-pilot.yaml", tmp_path, root=ROOT)
    s = result["summary"]
    assert s["runs"] == 12 and s["real_model_results"] is False and s["budget"]["calls"] > 0
    assert "No real model results" in (tmp_path / "report.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("fmt", ["narrative", "checklist", "structured"])
def test_stand_in_reads_every_format(fmt):
    for t in T.values():
        steps = parse_playbook(render(t.playbook, fmt))
        assert len(steps) == len(t.playbook.steps), (t.family, fmt)


def test_tools_follow_the_condition():
    names = lambda c: {x["name"] for x in tools_for(c)}  # noqa: E731
    assert "complete_step" in names("C1-soft") and "record_action" not in names("C1-soft")
    assert "record_action" in names("B0") and "add_timeline_entry" in names("B0")
    assert "add_timeline_entry" not in names("C2")
