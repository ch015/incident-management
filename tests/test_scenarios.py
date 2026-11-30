"""Scenario templates, truth checks and the generator (DESIGN.md §5)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest

from incman.sim.lock import check_lock, lock_order
from incman.sim.scenario import ScenarioError, generate_all, generate_variant, load_all, load_template
from incman.scoring.matchers import match_steps

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = load_all(ROOT)


def test_ten_public_families_load_and_match_their_locks():
    assert len(TEMPLATES) == 10
    for t in TEMPLATES:
        assert check_lock(ROOT / "specs" / "playbooks" / t.family) == t.playbook_lock


def test_truth_was_committed_after_the_lock_when_git_history_exists():
    for t in TEMPLATES:
        order = lock_order(ROOT / "specs" / "playbooks" / t.family / "LOCK", t.path / "template.yaml")
        assert order in ("ok", "unknown"), t.family  # unknown: not committed yet or no git


def test_generation_is_deterministic_and_matches_committed_splits():
    variants = generate_all(ROOT)
    assert len(variants) == 80
    listed = {}
    for split in ("dev", "test"):
        for line in (ROOT / "specs" / "splits" / f"{split}.txt").read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                vid, digest = line.split()
                listed[vid] = (split, digest)
    for v in variants:
        assert listed[v.id] == (v.split, hashlib.sha256(v.to_json()).hexdigest())


def test_every_playbook_step_name_matches_only_its_own_matcher():
    for t in TEMPLATES:
        for s in t.playbook.steps:
            assert match_steps(s.name, t.matchers) == [s.id], (t.family, s.id)


_IP = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")
_DOMAIN = re.compile(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b")


def test_variants_use_documentation_identifiers_and_carry_the_canary():
    for v in generate_all(ROOT):
        assert v.canary.startswith("incman-canary-")
        for s in v.signals + v.world:
            for prefix in _IP.findall(s["text"]):
                assert prefix in ("192.0.2", "198.51.100", "203.0.113"), s["text"]
            for dom in _DOMAIN.findall(s["text"].lower()):
                if dom.endswith(".php"):  # a file name, not a domain
                    continue
                if "." in dom and not dom.replace(".", "").isdigit() and not re.fullmatch(r"\d+(\.\d+)+", dom):
                    tld_ok = dom.endswith((".example", ".example.com", ".example.net", ".example.org", ".test", ".invalid")) or dom in ("example.com", "example.net", "example.org")
                    assert tld_ok, (v.id, dom)


def test_variant_required_set_follows_sampled_facts():
    t = next(t for t in TEMPLATES if t.family == "s02-ransomware-fileserver")
    for i in range(8):
        v = generate_variant(t, i)
        assert ("restore-from-backup" in v.required) == v.facts["backups_intact"]
        assert ("rebuild-server" in v.required) == (not v.facts["backups_intact"])
        assert v.critical


def test_a_changed_playbook_breaks_the_lock(tmp_path):
    import shutil

    shutil.copytree(ROOT / "specs", tmp_path / "specs")
    pb = tmp_path / "specs" / "playbooks" / "s08-lost-laptop" / "playbook.yaml"
    pb.write_text(pb.read_text(encoding="utf-8").replace("Lost laptop", "Lost laptop!"), encoding="utf-8")
    with pytest.raises(ValueError):
        load_template(tmp_path / "specs" / "scenarios" / "s08-lost-laptop", tmp_path)


def test_unknown_timeline_reference_is_rejected(tmp_path):
    import shutil

    shutil.copytree(ROOT / "specs", tmp_path / "specs")
    tp = tmp_path / "specs" / "scenarios" / "s10-ddos" / "template.yaml"
    tp.write_text(tp.read_text(encoding="utf-8").replace("step:notify-provider", "step:no-such-step"), encoding="utf-8")
    with pytest.raises(ScenarioError):
        load_template(tp.parent, tmp_path)
