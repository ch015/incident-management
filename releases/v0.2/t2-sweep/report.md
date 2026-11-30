# t2-sweep: T2 rule-based responder (synthetic scenarios)

**Read this first.** T2 results are mechanical (DESIGN.md §7.1). The responder forgets a step with the same assumed
probability in every condition, so omission differences between gated and ungated conditions show what the gate
mechanism does to an assumed forgetting rate. They are **not** evidence for H1, which needs LLM (T3a) or human (T3b)
responders. Timeline differences show the effect of the assumed manual-logging parameters (H3 is a T2 hypothesis
within the swept ranges). No real model and no person took part.

Runs: 11520 of 11520 planned (full); variants: 30 from 10 families; k = 3.

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.05, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.38 | 0 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 154 | 224 | 88.9% | 1 | 0.385 | 0 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 155 | 224 | 88.9% | 1 | 0.385 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0234 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.0214 | [0.0001, 0.0535] | 0.125 | 0.25 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.5 | [0.0091, 3.66] | 0.125 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.05, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.38 | 0 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 126 | 178 | 88.9% | 1 | 0.375 | 0 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 130 | 181 | 88.9% | 1 | 0.375 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0234 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.0214 | [0.0001, 0.0535] | 0.125 | 0.25 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.1 | [0.0091, 2.76] | 0.125 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.05, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.38 | 0 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 1 | 0.387 | 0 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 1 | 0.387 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00586 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.0214 | [0.0001, 0.0535] | 0.125 | 0.25 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.05, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.38 | 0 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 1 | 0.378 | 0 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 1 | 0.378 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00586 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.0214 | [0.0001, 0.0535] | 0.125 | 0.25 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.2, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.385 | 0 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 145 | 208 | 75.6% | 1 | 0.389 | 0 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 150 | 218 | 75.6% | 1 | 0.389 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00586 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0698) | 2 | 0.0675 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.0273 | [0.0002, 0.0565] | 0.0625 | 0.125 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 6.93 | [2.99, 10.9] | 0.00391 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.2, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.385 | 0 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 126 | 177 | 75.6% | 1 | 0.389 | 0 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 136 | 185 | 75.6% | 1 | 0.389 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00586 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.93) | 2 | -0.0726 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.0273 | [0.0002, 0.0565] | 0.0625 | 0.125 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 7.22 | [1.23, 13.2] | 0.00781 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.2, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.385 | 0 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 150 | 214 | 87.8% | 1 | 0.4 | 0 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 150 | 218 | 87.8% | 1 | 0.4 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.1068) | 2 | 0.101 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.0273 | [0.0002, 0.0565] | 0.0625 | 0.125 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.13 | [0.0091, 2.81] | 0.25 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.0, p_forget=0.2, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.385 | 0 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 1 | 0.389 | 0 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 1 | 0.389 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.9414) | 2 | -0.0604 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.0273 | [0.0002, 0.0565] | 0.0625 | 0.125 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.0303 | [0.0004, 0.1] | 0.5 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.05, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.571 | 0.38 | 0 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 154 | 224 | 88.9% | 0.571 | 0.375 | 0 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 155 | 224 | 88.9% | 0.571 | 0.375 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0156 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.403 | [0.326, 0.472] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.5 | [0.0091, 3.66] | 0.125 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.05, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.571 | 0.38 | 0 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 126 | 178 | 88.9% | 0.571 | 0.375 | 0 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 130 | 181 | 88.9% | 0.571 | 0.375 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0156 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.403 | [0.326, 0.472] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.1 | [0.0091, 2.76] | 0.125 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.05, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.571 | 0.38 | 0 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 0.571 | 0.388 | 0 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 0.571 | 0.388 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.403 | [0.326, 0.472] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.05, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.571 | 0.38 | 0 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 0.571 | 0.388 | 0 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 0.571 | 0.388 | 0 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.403 | [0.326, 0.472] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.2, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.6 | 0.375 | 0 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 145 | 208 | 75.6% | 0.6 | 0.375 | 0 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 150 | 218 | 75.6% | 0.6 | 0.375 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0698) | 2 | 0.0675 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.407 | [0.326, 0.478] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 6.93 | [2.99, 10.9] | 0.00391 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.2, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.6 | 0.375 | 0 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 126 | 177 | 75.6% | 0.6 | 0.375 | 0 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 136 | 185 | 75.6% | 0.6 | 0.375 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.93) | 2 | -0.0726 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.407 | [0.326, 0.478] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 7.22 | [1.23, 13.2] | 0.00781 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.2, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.6 | 0.375 | 0 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 150 | 214 | 87.8% | 0.571 | 0.38 | 0 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 150 | 218 | 87.8% | 0.571 | 0.38 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.1068) | 2 | 0.101 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.407 | [0.326, 0.478] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.13 | [0.0091, 2.81] | 0.25 | NA |

## Parameters: log_delay_median=5.0, log_drop=0.4, p_forget=0.2, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.6 | 0.375 | 0 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 0.571 | 0.375 | 0 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 0.571 | 0.375 | 0 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.9414) | 2 | -0.0604 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.407 | [0.326, 0.478] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.0303 | [0.0004, 0.1] | 0.5 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.05, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.857 | 0.333 | 2.48 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 154 | 224 | 88.9% | 0.857 | 0.342 | 2.54 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 155 | 224 | 88.9% | 0.857 | 0.342 | 2.48 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0156 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.159 | [0.0781, 0.242] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.5 | [0.0091, 3.66] | 0.125 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.05, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.857 | 0.333 | 2.48 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 126 | 178 | 88.9% | 0.833 | 0.326 | 1.8 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 130 | 181 | 88.9% | 0.833 | 0.326 | 1.74 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0156 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.159 | [0.0781, 0.242] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.1 | [0.0091, 2.76] | 0.125 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.05, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.857 | 0.333 | 2.48 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 0.857 | 0.35 | 2.54 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 0.857 | 0.35 | 2.48 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.159 | [0.0781, 0.242] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.05, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.857 | 0.333 | 2.48 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 0.833 | 0.326 | 1.75 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 0.833 | 0.326 | 1.75 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.159 | [0.0781, 0.242] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.2, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.833 | 0.333 | 2.13 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 145 | 208 | 75.6% | 0.857 | 0.351 | 2.63 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 150 | 218 | 75.6% | 0.857 | 0.35 | 2.85 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0698) | 2 | 0.0675 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.212 | [0.118, 0.305] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 6.93 | [2.99, 10.9] | 0.00391 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.2, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.833 | 0.333 | 2.13 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 126 | 177 | 75.6% | 0.833 | 0.333 | 2.06 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 136 | 185 | 75.6% | 0.833 | 0.333 | 2.2 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.93) | 2 | -0.0726 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.212 | [0.118, 0.305] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 7.22 | [1.23, 13.2] | 0.00781 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.2, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.833 | 0.333 | 2.13 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 150 | 214 | 87.8% | 0.857 | 0.353 | 2.89 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 150 | 218 | 87.8% | 0.857 | 0.353 | 2.89 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.1068) | 2 | 0.101 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.212 | [0.118, 0.305] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.13 | [0.0091, 2.81] | 0.25 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.0, p_forget=0.2, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.833 | 0.333 | 2.13 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 0.833 | 0.333 | 2.08 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 0.833 | 0.333 | 2.08 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.9414) | 2 | -0.0604 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.212 | [0.118, 0.305] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.0303 | [0.0004, 0.1] | 0.5 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.05, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.5 | 0.333 | 2.89 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 154 | 224 | 88.9% | 0.5 | 0.333 | 3.09 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 155 | 224 | 88.9% | 0.5 | 0.333 | 2.89 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0156 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.472 | [0.399, 0.543] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.5 | [0.0091, 3.66] | 0.125 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.05, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.5 | 0.333 | 2.89 | 1 |
| C1-soft | 17.8% | 0 | 0 | 0 | 126 | 178 | 88.9% | 0.5 | 0.333 | 2.16 | 1 |
| C1-hard | 17.8% | 0 | 0 | 0 | 130 | 181 | 88.9% | 0.5 | 0.333 | 2.16 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.111 | [-0.178, -0.0444] | 0.00781 | 0.0156 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.472 | [0.399, 0.543] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.1 | [0.0091, 2.76] | 0.125 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.05, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.5 | 0.333 | 2.89 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 0.5 | 0.333 | 3.17 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 155 | 224 | 91.1% | 0.5 | 0.333 | 3.09 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0104) | 2 | 0.0104 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.472 | [0.399, 0.543] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.05, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 0.5 | 0.333 | 2.89 | 1 |
| C1-soft | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 0.5 | 0.333 | 2.09 | 1 |
| C1-hard | 12.2% | 0 | 0 | 0 | 130 | 181 | 91.1% | 0.5 | 0.333 | 2.09 | 1 |
| C2 | 28.9% | 0 | 0 | 0 | 153 | 224 | 84.4% | 1 | 0.318 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.167 | [-0.222, -0.112] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.8405) | 2 | -0.174 | NA | 0.75 | 0.75 |
| H3: C2 vs B1 (greater) | 10 | 0.472 | [0.399, 0.543] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.726 | [0.0091, 2.4] | 0.5 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.2, p_heed=0.5, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.5 | 0.321 | 2.43 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 145 | 208 | 75.6% | 0.5 | 0.333 | 2.64 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 150 | 218 | 75.6% | 0.5 | 0.333 | 2.85 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.0698) | 2 | 0.0675 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.521 | [0.451, 0.586] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 6.93 | [2.99, 10.9] | 0.00391 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.2, p_heed=0.5, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.5 | 0.321 | 2.43 | 1 |
| C1-soft | 48.9% | 0.125 | 0 | 0 | 126 | 177 | 75.6% | 0.444 | 0.3 | 2.21 | 1 |
| C1-hard | 48.9% | 0.125 | 0 | 0 | 136 | 185 | 75.6% | 0.5 | 0.3 | 2.28 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.244 | [-0.332, -0.149] | 0.00195 | 0.00391 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.93) | 2 | -0.0726 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.521 | [0.451, 0.586] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 7.22 | [1.23, 13.2] | 0.00781 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.2, p_heed=0.9, team_size=1

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.5 | 0.321 | 2.43 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 150 | 214 | 87.8% | 0.5 | 0.333 | 3.19 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 150 | 218 | 87.8% | 0.5 | 0.343 | 3.13 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 1.1068) | 2 | 0.101 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.521 | [0.451, 0.586] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 1.13 | [0.0091, 2.81] | 0.25 | NA |

## Parameters: log_delay_median=60.0, log_drop=0.4, p_forget=0.2, p_heed=0.9, team_size=3

| condition | crit. omission runs | omission rate (med) | skip rate (med) | order viol. (med) | TTC_decl KM median (min) | TTC_decl p90 | clean containment | timeline recall (med) | precision (med) | ts error (med, min) | custody |
|---|---|---|---|---|---|---|---|---|---|---|---|
| B1 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 0.5 | 0.321 | 2.43 | 1 |
| C1-soft | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 0.472 | 0.333 | 2.5 | 1 |
| C1-hard | 22.2% | 0.1 | 0 | 0 | 136 | 184 | 87.8% | 0.5 | 0.333 | 2.4 | 1 |
| C2 | 73.3% | 0.2 | 0 | 0 | 135 | 196 | 61.1% | 1 | 0.316 | 0 | 1 |

| comparison | families | mean family difference | 95% CI | one-sided p | Holm p |
|---|---|---|---|---|---|
| H1_T2_analogue: C1-soft vs B1 (less) | 10 | -0.511 | [-0.638, -0.371] | 0.000977 | 0.00293 |
| H2_T2_analogue: C1-soft vs B1 (greater) (ratio 0.9414) | 2 | -0.0604 | NA | 0.25 | 0.25 |
| H3: C2 vs B1 (greater) | 10 | 0.521 | [0.451, 0.586] | 0.000977 | 0.00293 |
| hard_gate_cost_ttc: C1-hard vs C1-soft (greater) | 10 | 0.0303 | [0.0004, 0.1] | 0.5 | NA |

Notes: H2 uses the linear families only (S1, S8), so its exact test has 2^2 = 4 sign assignments and its smallest
possible p is 0.25. H1 and H2 are labelled `T2_analogue` because their hypotheses are about T3a/T3b responders.
