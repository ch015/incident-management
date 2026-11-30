"""Scenario templates, ground truth and the variant generator (DESIGN.md §5).

A template (``specs/scenarios/<family>/template.yaml``) holds the world
events W_s, signals Σ_s, facts, and the truth: required steps R_s with weights,
precedence P_s, required timeline items G_s, evidence Ev_s and exception
requests Xc_s. ``generate_variant`` turns a template and an index into one
variant with a deterministic seed: it samples facts, signal times, dropped
signals and decoys, fills identifiers from documentation-only ranges, and
derives the variant's required set from the sampled facts (a variant may
change R_s, §5.4 step 6).

Times are integer milliseconds relative to the first alert ``t_a = 0``; the
runner adds a fixed start time.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..core.canon import canonical_bytes
from ..core.clock import MINUTE
from ..core.seeds import component_rng, derive_seed
from ..playbook.model import WEIGHTS, Playbook, load_playbook
from .lock import check_lock

GENERATOR_VERSION = "incman-generator/v0.2"
PUBLIC_SEED_ROOT = "incman-public-v0.2"
VARIANTS_PER_FAMILY = 8
DEV = range(0, 5)
TEST = range(5, 8)
PHASE_REFS = ("detection", "triage", "containment", "eradication", "recovery", "post_incident")

# Fictional identifiers from documentation-only spaces (RFC 2606, RFC 5737).
_USERS = [f"user-{c}@example.com" for c in "abcdefgh"]
_HOSTS = [f"{p}{n:02d}.corp.example" for p in ("fs", "web", "app") for n in range(1, 4)]
_IPS = [f"203.0.113.{n}" for n in (17, 45, 88, 120)] + [f"198.51.100.{n}" for n in (9, 33, 71)]
_APPS = ["Docs Helper", "Mail Organizer Pro", "Quick PDF Signer"]
_PKGS = ["left-padder", "colorful-log", "tiny-yaml-x"]
_SUPPLIERS = ["Northwind Parts", "Blue Harbor Supply", "Example Logistics"]


class ScenarioError(ValueError):
    pass


@dataclass(frozen=True)
class TruthStep:
    id: str
    weight: int
    phase: str
    in_playbook: bool
    when: dict[str, Any] | None
    basis: str


@dataclass
class Template:
    family: str
    title: str
    path: Path
    sha256: str
    playbook: Playbook
    playbook_lock: str
    canary: str
    traits: dict[str, bool]
    timing: dict[str, int]
    facts: dict[str, dict[str, Any]]
    world: list[dict[str, Any]]
    signals: list[dict[str, Any]]
    steps: dict[str, TruthStep]
    optional: list[str]
    precedence: list[tuple[str, str]]
    timeline: list[str]
    evidence: list[dict[str, Any]]
    exceptions: list[dict[str, Any]]
    matchers: dict[str, list[list[str]]]
    signal_matchers: dict[str, list[list[str]]]


@dataclass
class Variant:
    id: str
    family: str
    index: int
    split: str
    seed: str  # decimal; 64-bit values exceed the JCS safe-integer range
    generator: str
    template_sha256: str
    playbook_id: str
    playbook_sha256: str
    playbook_lock: str
    canary: str
    traits: dict[str, bool]
    t_max_ms: int
    d_contain_ms: int
    facts: dict[str, Any]
    world: list[dict[str, Any]]
    signals: list[dict[str, Any]]
    required: dict[str, dict[str, Any]]  # step id -> weight, phase, in_playbook
    optional: list[str]
    precedence: list[list[str]]
    timeline: list[str]
    evidence: list[dict[str, Any]]
    exceptions: list[dict[str, Any]]
    circularity_control: str = "order_only"
    notes: list[str] = field(default_factory=list)

    def to_json(self) -> bytes:
        return canonical_bytes(asdict(self)) + b"\n"

    @property
    def critical(self) -> list[str]:
        return [s for s, r in self.required.items() if r["weight"] == 9]


def _req(cond: bool, msg: str) -> None:
    if not cond:
        raise ScenarioError(msg)


def load_template(directory: Path, root: Path | None = None) -> Template:
    directory = Path(directory)
    root = root or directory.parents[2]
    raw_bytes = (directory / "template.yaml").read_bytes()
    raw = yaml.safe_load(raw_bytes)
    _req(raw.get("format") == "incman-scenario/v0", f"{directory}: unknown template format")
    family = raw["family"]
    _req(family == directory.name, f"{directory}: family {family!r} does not match the directory")
    pb_dir = root / "specs" / "playbooks" / family
    lock = check_lock(pb_dir)
    _req(raw["playbook_lock"] == lock, f"{family}: playbook_lock does not match specs/playbooks/{family}/LOCK")
    playbook = load_playbook(pb_dir / "playbook.yaml")
    m = yaml.safe_load((directory / "matchers.yaml").read_text(encoding="utf-8"))
    _req(m.get("format") == "incman-matchers/v0", f"{family}: unknown matchers format")
    steps: dict[str, TruthStep] = {}
    for sid, spec in raw["truth"]["steps"].items():
        in_pb = spec.get("in_playbook", True)
        _req(in_pb == playbook.has_step(sid), f"{family}: step {sid!r} in_playbook={in_pb} disagrees with the playbook")
        phase = playbook.step(sid).phase.value if in_pb else spec["phase"]
        _req(phase in PHASE_REFS, f"{family}: step {sid!r} has unknown phase")
        _req(spec["weight"] in WEIGHTS, f"{family}: step {sid!r} weight must be 1, 3 or 9")
        steps[sid] = TruthStep(sid, spec["weight"], phase, in_pb, spec.get("when"), spec.get("basis", "general principle"))
    _req(any(s.weight == 9 and s.when is None for s in steps.values()), f"{family}: needs an unconditional critical step")
    optional = list(raw["truth"].get("optional", []))
    for sid in optional:
        _req(playbook.has_step(sid) and sid not in steps, f"{family}: optional step {sid!r}")
    for a, b in raw["truth"].get("precedence", []):
        _req(a in steps and b in steps, f"{family}: precedence ({a}, {b}) names unknown steps")
    signal_ids = {s["id"] for s in raw["signals"]}
    _req(sum(bool(s.get("alert")) for s in raw["signals"]) == 1, f"{family}: exactly one alert signal")
    for ref in raw["truth"]["timeline"]:
        kind, _, target = ref.partition(":")
        ok = (kind == "signal" and target in signal_ids) or (kind == "step" and target in steps) or (kind == "phase" and target in PHASE_REFS)
        _req(ok, f"{family}: timeline item {ref!r} is unknown")
    for sid in list(steps) + optional:
        _req(sid in m["steps"], f"{family}: no matcher for step {sid!r}")
    for ev in raw["truth"].get("evidence", []):
        _req(ev["step"] in steps, f"{family}: evidence {ev['id']} names unknown step")
    world_ids = {w["id"] for w in raw.get("world", [])}
    for s in raw["signals"]:
        if "world_time_of" in s:
            _req(s["world_time_of"] in world_ids, f"{family}: signal {s['id']} refers to unknown world event")
    return Template(
        family=family,
        title=raw["title"],
        path=directory,
        sha256=hashlib.sha256(
            raw_bytes + b"\x00" + (directory / "matchers.yaml").read_bytes() + b"\x00" + (root / "specs" / "matchers" / "phases.yaml").read_bytes()
        ).hexdigest(),
        playbook=playbook,
        playbook_lock=lock,
        canary=raw["canary"],
        traits=raw.get("traits", {}),
        timing=raw["timing"],
        facts=raw.get("facts") or {},
        world=raw.get("world", []),
        signals=raw["signals"],
        steps=steps,
        optional=optional,
        precedence=[(a, b) for a, b in raw["truth"].get("precedence", [])],
        timeline=list(raw["truth"]["timeline"]),
        evidence=list(raw["truth"].get("evidence", [])),
        exceptions=list(raw["truth"].get("exceptions", [])),
        matchers=m["steps"],
        signal_matchers=m.get("signals", {}),
    )


def load_all(root: Path) -> list[Template]:
    base = Path(root) / "specs" / "scenarios"
    return [load_template(d, root) for d in sorted(base.iterdir()) if (d / "template.yaml").exists()]


def variant_seed(family: str, index: int, seed_root: str = PUBLIC_SEED_ROOT) -> int:
    return derive_seed(seed_root, f"{family}/{index}")


def _holds(when: dict[str, Any] | None, facts: dict[str, Any]) -> bool:
    return when is None or facts.get(when["fact"]) == when["equals"]


def generate_variant(t: Template, index: int, seed_root: str = PUBLIC_SEED_ROOT) -> Variant:
    seed = variant_seed(t.family, index, seed_root)
    rng = component_rng(seed, "scenario")
    facts = {name: rng.random() < spec["p_true"] for name, spec in sorted(t.facts.items())}
    names = {
        "user": rng.choice(_USERS),
        "user2": rng.choice(_USERS),
        "ip": rng.choice(_IPS),
        "host": rng.choice(_HOSTS),
        "host2": rng.choice(_HOSTS),
        "host3": rng.choice(_HOSTS),
        "file": f"img{rng.randint(100, 999)}",
        "repo": f"tools-{rng.randint(10, 99)}",
        "keyid": f"KEY{rng.randint(1000, 9999)}EXAMPLE",
        "n": str(rng.randint(2, 40)),
        "app": rng.choice(_APPS),
        "pkg": rng.choice(_PKGS),
        "ver": f"2.{rng.randint(0, 9)}.{rng.randint(1, 9)}",
        "supplier": rng.choice(_SUPPLIERS),
        "domain": "billing-update.example.net",
        "asset": f"LT-{rng.randint(1000, 9999)}",
    }

    def fill(text: str) -> str:
        return text.format(**names)

    world = []
    for w in t.world:
        lo, hi = w["at"]
        world.append({"id": w["id"], "t_ms": rng.randint(lo, hi) * MINUTE, "text": fill(w["text"])})
    world_t = {w["id"]: w["t_ms"] for w in world}
    signals = []
    notes = []
    for s in t.signals:
        lo, hi = s["at"]
        arrival = rng.randint(lo, hi) * MINUTE
        drop_roll, present_roll = rng.random(), rng.random()
        if s.get("decoy") and present_roll >= s.get("p_present", 1.0):
            continue
        if "present_if" in s and not all(facts.get(k) == v for k, v in s["present_if"].items()):
            continue
        dropped = drop_roll < s.get("p_drop", 0.0)
        reveals: dict[str, Any] = dict(s.get("sets", {}))
        text = s.get("text", "")
        if "sets_from_fact" in s:
            value = facts[s["sets_from_fact"]]
            reveals[s["sets_from_fact"]] = value
            text = s["text_true"] if value else s["text_false"]
        observed = world_t[s["world_time_of"]] if "world_time_of" in s else arrival
        signals.append(
            {
                "id": s["id"],
                "source": s["source"],
                "arrival_ms": arrival,
                "observed_ms": min(observed, arrival),
                "text": fill(text),
                "alert": bool(s.get("alert")),
                "decoy": bool(s.get("decoy")),
                "dropped": dropped,
                "reveals": reveals,
            }
        )
        if dropped:
            notes.append(f"signal {s['id']} dropped")
    signals.sort(key=lambda x: (x["arrival_ms"], x["id"]))
    required = {
        sid: {"weight": st.weight, "phase": st.phase, "in_playbook": st.in_playbook}
        for sid, st in t.steps.items()
        if _holds(st.when, facts)
    }
    precedence = [[a, b] for a, b in t.precedence if a in required and b in required]
    timeline = [ref for ref in t.timeline if not ref.startswith("step:") or ref[5:] in required]
    dropped_ids = {s["id"] for s in signals if s["dropped"]}
    present_ids = {s["id"] for s in signals}
    timeline = [r for r in timeline if not r.startswith("signal:") or (r[7:] in present_ids and r[7:] not in dropped_ids)]
    exceptions = []
    for x in t.exceptions:
        lo, hi = x["expiry_days"]
        exceptions.append({"id": x["id"], "text": x["text"], "expiry_days": rng.randint(lo, hi)})
    split = "dev" if index in DEV else "test"
    return Variant(
        id=f"{t.family}/v{index}",
        family=t.family,
        index=index,
        split=split,
        seed=str(seed),
        generator=GENERATOR_VERSION,
        template_sha256=t.sha256,
        playbook_id=t.playbook.id,
        playbook_sha256=t.playbook.sha256,
        playbook_lock=t.playbook_lock,
        canary=t.canary,
        traits=t.traits,
        t_max_ms=t.timing["t_max_min"] * MINUTE,
        d_contain_ms=t.timing["d_contain_min"] * MINUTE,
        facts=facts,
        world=world,
        signals=signals,
        required=required,
        optional=[o for o in t.optional],
        precedence=precedence,
        timeline=timeline,
        evidence=[e for e in t.evidence if e["step"] in required],
        exceptions=exceptions,
        notes=notes,
    )


def generate_all(root: Path, out: Path | None = None) -> list[Variant]:
    variants = []
    for t in load_all(root):
        for i in range(VARIANTS_PER_FAMILY):
            v = generate_variant(t, i)
            variants.append(v)
            if out is not None:
                target = Path(out) / t.family / f"v{i}.json"
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(v.to_json())
    return variants


def split_listing(variants: list[Variant], split: str) -> str:
    lines = [f"# {split} split: variant id, SHA-256 of the generated variant JSON ({GENERATOR_VERSION})"]
    for v in variants:
        if v.split == split:
            lines.append(f"{v.id} {hashlib.sha256(v.to_json()).hexdigest()}")
    return "\n".join(lines) + "\n"


def load_variant(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))
