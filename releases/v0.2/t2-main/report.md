# t2-main: T2 rule-based responder (synthetic scenarios)

**Read this first.** T2 results are mechanical (DESIGN.md §7.1). The responder forgets a step with the same assumed
probability in every condition, so omission differences between gated and ungated conditions show what the gate
mechanism does to an assumed forgetting rate. They are **not** evidence for H1, which needs LLM (T3a) or human (T3b)
responders. Timeline differences show the effect of the assumed manual-logging parameters (H3 is a T2 hypothesis
within the swept ranges). No real model and no person took part.

Runs: 900 of 900 planned (full); variants: 30 from 10 families; k = 5.

## Parameters: default parameters

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B0 | 39.3% | 0.1 | 0 | 0 | 149 | 226 | 80.7% | 0.714 | 0.357 | 0 | 1 |
| B1 | 39.3% | 0.1 | 0 | 0 | 149 | 226 | 80.7% | 0.714 | 0.357 | 0 | 1 |
| C1-soft | 15.3% | 0 | 0 | 0 | 132 | 186 | 89.3% | 0.714 | 0.355 | 0 | 1 |
| C1-hard | 15.3% | 0 | 0 | 0 | 133 | 189 | 89.3% | 0.714 | 0.357 | 0 | 1 |
| C2 | 39.3% | 0.1 | 0 | 0 | 149 | 226 | 80.7% | 1 | 0.327 | 0 | 1 |
| C3-soft | 15.3% | 0 | 0 | 0 | 132 | 186 | 89.3% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.24 | [-0.317, -0.167] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8457) | 2 | -0.168 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.29 | [0.246, 0.333] | 0.000977 | 0.00293 |
| H3_aux_C3_vs_C1: C3-soft vs C1-soft (greater) | 10 | 0.318 | [0.281, 0.355] | 0.000977 | NA |
| H1_aux_C3_vs_C2: C3-soft vs C2 (less) | 10 | -0.24 | [-0.317, -0.167] | 0.000977 | NA |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.49 | [0.0061, 1.62] | 0.5 | NA |

Notes: H2 uses the linear families only (S1, S8), so its exact test has 2^2 = 4 sign assignments and its smallest
possible p is 0.25. H1 and H2 are labelled `T2_analogue` because their hypotheses are about T3a/T3b responders.
