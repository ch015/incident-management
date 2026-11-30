# t3a-pilot: T3a responder loop, fixture replay (synthetic scenarios)

**No real model results.** This run replayed recorded fixtures produced by a scripted stand-in
(`src/incman/llm/scripted.py`), not by a language model. It checks the T3a pipeline (loop, tools, gates, fixture
replay, budget, scoring) only. The numbers describe the stand-in's fixed policy and must not be read as findings.

Runs: 12 of 12 planned (full); variants: 2 from 2 families; k = 1.

## Parameters: default parameters

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B0 | 0.0% | 0.05 | 0 | 0 | 160 | 306 | 100.0% | 0.417 | 0.348 | 0.616 | 1 |
| B1 | 0.0% | 0.05 | 0 | 0 | 160 | 306 | 100.0% | 0.417 | 0.348 | 0.616 | 1 |
| C1-soft | 0.0% | 0.05 | 0 | 0.333 | 163 | 309 | 100.0% | 0.333 | 0.3 | 0.753 | 1 |
| C1-hard | 0.0% | 0.05 | 0 | 0.333 | 163 | 309 | 100.0% | 0.333 | 0.3 | 0.753 | 1 |
| C2 | 0.0% | 0.05 | 0 | 0 | 152 | 294 | 100.0% | 1 | 0.367 | 0 | 1 |
| C3-soft | 0.0% | 0.05 | 0 | 0.333 | 157 | 299 | 100.0% | 1 | 0.347 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 2 | 0 | NA | 1 | 1 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0143) | 2 | 0.0142 | NA | 0.25 | 0.75 |
| H3: C2 vs B1 (greater) | 2 | 0.583 | NA | 0.25 | 0.75 |
| H3_aux_C3_vs_C1: C3-soft vs C1-soft (greater) | 2 | 0.667 | NA | 0.25 | NA |
| H1_aux_C3_vs_C2: C3-soft vs C2 (less) | 2 | 0 | NA | 1 | NA |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 2 | 0 | NA | 1 | NA |

Notes: H2 uses the linear families only (S1, S8), so its exact test has 2^2 = 4 sign assignments and its smallest
possible p is 0.25. H1 and H2 are labelled `T2_analogue` because their hypotheses are about T3a/T3b responders.
