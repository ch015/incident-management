# Synthetic alert fixtures

Hand-written records with the **field layout** of Chainsaw 2.18.1 (`hunt --jsonl` / `--json`)
and Hayabusa 4.5.1 (`dfir-timeline -t jsonl`, CSV) output, plus generic JSON. All values are
invented: host names use `.example` (RFC 2606), addresses use 192.0.2.0/24 (RFC 5737),
rule titles and IDs are made up. No record comes from a real log or a real rule.
The real-tool check (public EVTX samples, SigmaHQ rules) is in docs/real-use/ and does
not commit any of that data.
