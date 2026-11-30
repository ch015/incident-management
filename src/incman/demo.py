"""Scripted, deterministic sample run (no network, no LLM).

A fixed script plays the responder on the sample playbook. The seed changes
only timings and one scenario fact. The responder forgets one critical step
before leaving containment, so the three gate modes show different traces:
``none`` moves on and leaves the step open, ``soft`` warns, ``hard`` blocks.
After a warning or block the scripted responder completes the open steps and
retries. This is a demonstration, not the T2 responder model (v0.3).
"""

from __future__ import annotations

import calendar
import json
import secrets
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path

from .case.engine import CaseEngine
from .case.state import replay
from .case.phases import Phase
from .core.anchor import HeadAnchorSink, HmacSigner, read_anchors
from .core.clock import MINUTE, VirtualClock
from .core.seeds import component_rng
from .core.store import EventStore, export_jsonl
from .core.verify import VerifyReport, verify_records
from .playbook.model import Playbook, load_playbook
from .timeline.projection import project, summary, to_json_bytes, to_markdown

START_MS = calendar.timegm((2026, 1, 5, 9, 0, 0)) * 1000
OUTPUT_FILES = ("case.sqlite", "anchors.jsonl", "events.jsonl", "timeline.json", "timeline.md", "timeline-summary.md", "summary.json")
KEY_FILE = "verifier.key"


def sample_playbook_path() -> Path:
    return Path(str(files("incman") / "samples" / "phishing-mailbox.yaml"))


@dataclass
class DemoResult:
    case_id: str
    out: Path
    report: VerifyReport
    summary: dict


def _responder(engine: CaseEngine, clock: VirtualClock, seed: int, actor: str) -> None:
    rng = component_rng(seed, "responder")

    def wait(lo: int, hi: int) -> None:
        clock.advance(rng.randint(lo, hi) * MINUTE)

    def complete(step: str, note: str | None = None) -> None:
        wait(2, 9)
        engine.complete_step(step, actor=actor, note=note)

    def move(target: Phase) -> None:
        wait(1, 4)
        result = engine.request_transition(target, actor=actor)
        if not result.allowed:
            for step in result.unresolved:
                complete(step, note="completed after gate prompt")
            wait(1, 2)
            result = engine.request_transition(target, actor=actor)
            assert result.allowed

    complete("confirm-alert")
    move(Phase.TRIAGE)
    complete("scope-mailboxes")
    complete("classify-severity")
    engine.add_observable("ipv4", "203.0.113.45", actor=actor)
    engine.add_observable("email", "billing-update@phish.example", actor=actor)
    move(Phase.CONTAINMENT)
    complete("preserve-mail-logs")
    complete("reset-credentials")
    # revoke-sessions is forgotten on purpose here.
    move(Phase.ERADICATION)
    complete("remove-forwarding-rules")
    complete("block-sender")
    move(Phase.RECOVERY)
    if engine.state.facts.get("mail_deleted") is True:
        complete("recover-deleted-mail")
    complete("restore-access")
    wait(3, 8)
    engine.add_note(
        "Back-dated entry: user said they clicked the link before the first alert.",
        actor=actor,
        event_time=START_MS,
    )
    move(Phase.POST_INCIDENT)
    complete("write-review")
    complete("update-playbook")


def run_demo(
    out: Path,
    *,
    seed: int = 7,
    gate: str = "soft",
    anchor_interval: int = 8,
    key: bytes | None = None,
    force: bool = False,
) -> DemoResult:
    out.mkdir(parents=True, exist_ok=True)
    existing = [name for name in OUTPUT_FILES if (out / name).exists()]
    if existing and not force:
        raise FileExistsError(f"{out} already holds demo output ({', '.join(existing)}); use --force or another --out")
    for name in existing:
        (out / name).unlink()
    if key is None:
        key = secrets.token_bytes(32)
        key_path = out / KEY_FILE
        key_path.write_text(key.hex() + "\n", encoding="utf-8")
        key_path.chmod(0o600)

    playbook: Playbook = load_playbook(sample_playbook_path())
    case_id = f"case-demo-{seed}"
    clock = VirtualClock(START_MS)
    scenario = component_rng(seed, "scenario")
    signer = HmacSigner(key)
    sink = HeadAnchorSink(out / "anchors.jsonl", interval=anchor_interval, clock=clock.now)

    with EventStore(out / "case.sqlite", mac=signer, observers=[sink]) as store:
        clock.advance(scenario.randint(5, 20) * MINUTE)
        engine = CaseEngine.open(store, clock, case_id, title="Suspicious mailbox rule (synthetic)", actor="analyst-1", playbook=playbook, gate=gate)
        engine.assign("analyst-1", actor="lead-1")
        engine.ingest_signal(
            "sig-1", source="mail-gateway", summary="new external forwarding rule on user-a@example.com", observed_at=START_MS + 2 * MINUTE
        )
        clock.advance(scenario.randint(3, 10) * MINUTE)
        engine.ingest_signal(
            "sig-2", source="identity-provider", summary="sign-in for user-a@example.com from 203.0.113.45", observed_at=clock.now() - MINUTE
        )
        engine.set_fact("mail_deleted", scenario.random() < 0.5, actor="analyst-1")
        _responder(engine, clock, seed, "analyst-1")
        clock.advance(10 * MINUTE)
        result = engine.close(actor="lead-1", confirm=True, summary="sample run finished")
        sink.checkpoint(result.event)
        events = store.events(case_id)
        report = verify_records(case_id, store.raw_records(case_id), anchors=read_anchors(sink.path, case_id), signer=signer)

    entries = project(events)
    (out / "events.jsonl").write_bytes(export_jsonl(events))
    (out / "timeline.json").write_bytes(to_json_bytes(entries))
    # Full timeline: shows the back-dated note (RQ2). The summary keeps the v0.1
    # type list, whose final membership is fixed with G_s in v0.2 (IMPL-REVIEW I-m10).
    (out / "timeline.md").write_text(to_markdown(entries, title=f"Timeline: {case_id}"), encoding="utf-8")
    (out / "timeline-summary.md").write_text(to_markdown(summary(entries), title=f"Summary timeline: {case_id}"), encoding="utf-8")
    state = engine.state
    omitted = [s.id for s in playbook.steps if state.in_scope(s) and s.id not in state.completed]
    info = {
        "case_id": case_id,
        "seed": seed,
        "gate": gate,
        "events": len(events),
        "head_hash": report.head_hash,
        "phase_regressions": state.regressions,
        "gate_warnings": state.gate_warnings,
        "gate_blocks": state.gate_blocks,
        "completed_steps": len(state.completed),
        "skipped_steps": sorted(state.skipped),
        "open_applicable_steps": omitted,
        "verify_ok": report.ok,
        "replay_violations": len(replay(case_id, events, playbook).violations),
    }
    (out / "summary.json").write_text(json.dumps(info, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return DemoResult(case_id, out, report, info)
