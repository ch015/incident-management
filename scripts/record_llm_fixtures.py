"""Record offline LLM fixtures from the scripted stand-in (not a model).

    uv run python scripts/record_llm_fixtures.py [--config experiments/t3a-pilot.yaml]

Runs the T3a loop with ``ScriptedPolicy`` for every work item of the config
and writes every (request key, response) pair to the config's fixture file.
No network. Re-run after changing the prompt, tools, renderers or scenarios,
because request keys cover all of them.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import yaml

from incman.llm.provider import RecordingProvider
from incman.llm.responder import run_llm
from incman.llm.scripted import ScriptedPolicy
from incman.sim.scenario import generate_variant, load_all

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", default="experiments/t3a-pilot.yaml")
    args = ap.parse_args()
    cfg = yaml.safe_load((ROOT / args.config).read_text(encoding="utf-8"))
    templates = {t.family: t for t in load_all(ROOT)}
    records = []
    for family in cfg["families"]:
        t = templates[family]
        for i in cfg["variant_indices"]:
            v = json.loads(generate_variant(t, i).to_json())
            for cond in cfg["conditions"]:
                for k in range(int(cfg.get("reps", 1))):
                    rec = RecordingProvider(ScriptedPolicy())
                    run_llm(v, cond, k, t.playbook, t.matchers, rec, model=cfg["model"], max_turns=int(cfg.get("max_turns", 40)), root=ROOT)
                    records += rec.records
    out = ROOT / cfg["fixtures"]
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for r in records:
            fh.write(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n")
    print(f"wrote {len(records)} fixture records to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
