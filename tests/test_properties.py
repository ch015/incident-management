"""T1 property tests (DESIGN.md §13 v0.1 DoD).

* hard gate cannot be bypassed through the engine API, including by
  reopening the case and by setting a fact back (IMPL-REVIEW I-M4);
* the timeline projection is complete (every event exactly once, ordered);
* replaying a log reproduces live state, and the chain always verifies;
* the same action sequence produces byte-identical logs.
"""

from hypothesis import given
from hypothesis import strategies as st

from incman.case.engine import CaseEngine, CaseError
from incman.case.phases import PHASES, Phase, TransitionError
from incman.case.state import replay
from incman.core.clock import MINUTE, VirtualClock
from incman.core.store import EventStore, export_jsonl
from incman.core.verify import verify_records
from incman.playbook.model import load_playbook
from incman.timeline.projection import project

from .conftest import FIXTURES, T0

PLAYBOOK = load_playbook(FIXTURES / "playbooks" / "small.yaml")
STEP_IDS = [s.id for s in PLAYBOOK.steps]

action = st.one_of(
    st.tuples(st.just("complete"), st.sampled_from(STEP_IDS)),
    st.tuples(st.just("skip"), st.sampled_from(STEP_IDS)),
    st.tuples(st.just("move"), st.sampled_from(PHASES), st.booleans()),
    st.tuples(st.just("fact"), st.booleans()),
    st.tuples(st.just("note"), st.text(max_size=16), st.integers(0, 20)),
    st.tuples(st.just("wait"), st.integers(0, 30)),
    st.tuples(st.just("close"), st.booleans()),
    st.tuples(st.just("reopen")),
)
actions = st.lists(action, max_size=40)


def run(store: EventStore, gate: str, script, check=None) -> CaseEngine:
    clock = VirtualClock(T0)
    engine = CaseEngine.open(store, clock, "case-p", title="prop", actor="a1", playbook=PLAYBOOK, gate=gate)
    for act in script:
        kind = act[0]
        before = engine.state.phase
        n_before = len(store.events("case-p"))
        if kind == "reopen":
            try:
                CaseEngine(store, clock, "case-p")  # without the playbook
            except CaseError:
                pass
            else:
                raise AssertionError("reopening a playbook case without its playbook must fail")
            engine = CaseEngine(store, clock, "case-p", PLAYBOOK)
            continue
        try:
            if kind == "complete":
                engine.complete_step(act[1], actor="a1")
            elif kind == "skip":
                engine.skip_step(act[1], actor="a1", reason="property test", approved_by="lead")
            elif kind == "move":
                result = engine.request_transition(act[1], actor="a1", confirm=act[2])
                if check:
                    check(engine, before, result)
            elif kind == "fact":
                engine.set_fact("backup", act[1], actor="a1")
            elif kind == "note":
                clock.advance(act[2] * MINUTE)
                engine.add_note(act[1], actor="a1", event_time=max(T0, clock.now() - act[2] * MINUTE))
            elif kind == "wait":
                clock.advance(act[1] * MINUTE)
            elif kind == "close":
                if engine.state.phase == Phase.POST_INCIDENT:
                    engine.close(actor="a1", confirm=act[1])
        except (CaseError, TransitionError):
            # Rejected calls must leave no trace in the log (IMPL-REVIEW I-m12).
            assert len(store.events("case-p")) == n_before
    return engine


@given(actions)
def test_hard_gate_cannot_be_bypassed(script):
    def check(engine, before, result):
        if result.allowed and result.phase.index > before.index:
            assert result.unresolved == ()
            # Independent oracle: a conditional step is in scope if any fact_set so far made it hold.
            events = engine.store.events("case-p")
            facts_seen = [(e.payload["name"], e.payload["value"]) for e in events if e.type == "fact_set"]
            done = {e.payload["step_id"] for e in events if e.type in ("step_completed", "step_skipped")}
            in_scope = [
                s
                for s in PLAYBOOK.steps
                if s.when is None
                or any(n == s.when.fact and v == s.when.equals and type(v) is type(s.when.equals) for n, v in facts_seen)
            ]
            open_steps = [s.id for s in in_scope if s.critical and s.phase.index <= before.index and s.id not in done]
            assert open_steps == []

    with EventStore(":memory:") as store:
        engine = run(store, "hard", script, check)
        state = replay("case-p", store.events("case-p"), PLAYBOOK)
        assert state.violations == [] and engine.state.violations == []
        if state.closed:
            assert state.unresolved_critical(PLAYBOOK, Phase.POST_INCIDENT) == []
        assert engine.state == state


@given(actions, st.sampled_from(["none", "soft", "hard"]))
def test_projection_is_complete_and_ordered(script, gate):
    with EventStore(":memory:") as store:
        run(store, gate, script)
        events = store.events("case-p")
        entries = project(events)
        assert sorted(e.seq for e in entries) == [e.seq for e in events]
        assert [(e.event_time, e.seq) for e in entries] == sorted((e.event_time, e.seq) for e in entries)
        assert all(e.lag_ms >= 0 for e in entries)
        assert verify_records("case-p", store.raw_records("case-p")).ok
        assert replay("case-p", events, PLAYBOOK).violations == []  # engine never writes a rule breach


@given(actions, st.sampled_from(["none", "soft", "hard"]))
def test_same_actions_give_byte_identical_logs(script, gate):
    outputs = []
    for _ in range(2):
        with EventStore(":memory:") as store:
            run(store, gate, script)
            outputs.append(export_jsonl(store.events("case-p")))
    assert outputs[0] == outputs[1]
