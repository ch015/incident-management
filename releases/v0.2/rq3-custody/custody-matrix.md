# RQ3 expected detection matrix vs verifier (synthetic logs)

Matrix Agreement: **1.0** over 117 sub-cells. False Alarm Rate on untampered logs: 0.0.

Each cell shows observed detection for the change before the last anchor / after it (K8: forward shift outside the bounds / forward shift after the last anchor / backward shift of the whole log). `!` marks a disagreement with the expectation.

K8 is run as forgery by the writer in every column (chain, MACs and anchor hashes recomputed); the attacker columns differ only in whether `anchored_at` is rewritten too (A2). The K8 row tests the time-bound mechanism, not the A0/A1 definitions.

| type | A0·N | A0·H | A1·N | A1·H | A1·M | A2·H | A2·M |
|---|---|---|---|---|---|---|---|
| K1 | ✓/✓ | ✓/✓ | ✗/✗ | ✓/✗ | ✓/✓ | ✗/✗ | ✓/✓ |
| K2 | ✓/✓ | ✓/✓ | ✗/✗ | ✓/✗ | ✓/✓ | ✗/✗ | ✓/✓ |
| K3 | ✓/✓ | ✓/✓ | ✗/✗ | ✓/✗ | ✓/✓ | ✗/✗ | ✓/✓ |
| K4 | ✓/✓ | ✓/✓ | ✗/✗ | ✓/✗ | ✓/✓ | ✗/✗ | ✓/✓ |
| K5 | ✓/✓ | ✓/✓ | ✗/✗ | ✓/✗ | ✓/✓ | ✗/✗ | ✓/✓ |
| K6 | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ |
| K7 | — | — | ✗ | ✓ | ✓ | ✗ | ✓ |
| K8 | ✗/✗/✗ | ✓/✗/✓ | ✗/✗/✗ | ✓/✗/✓ | ✗/✗/✗ | ✗/✗/✗ | ✗/✗/✗ |
| K9 | ✗/✗ | ✓/✗ | ✗/✗ | ✓/✗ | ✗/✗ | ✗/✗ | ✗/✗ |

Localization (detected cells whose first damaged record is defined): 34 exact, 6 by anchor range, of 48; other outcomes: off-by-1.
