#!/usr/bin/env bash
# Run Chainsaw (SigmaHQ rules) and Hayabusa (its bundled rules) over all EVTX samples.
#   scripts/realuse/detect.sh [CACHE]   -> CACHE/out/chainsaw.jsonl, hayabusa.jsonl, hayabusa.csv, hayabusa.json
set -euo pipefail
CACHE="${1:-${TMPDIR:-/tmp}/incman-realuse}"
EVTX="$CACHE/evtx/EVTX-ATTACK-SAMPLES-4ceed2f4706daf601c212a8f91c113dd85349a2c"
mkdir -p "$CACHE/out"
cd "$CACHE"
if [ ! -s out/chainsaw.jsonl ]; then
  start=$(date +%s)
  ./chainsaw/chainsaw/chainsaw hunt -q --skip-errors -s sigma/rules -m dl/sigma-event-logs-all.yml --jsonl -o out/chainsaw.jsonl "$EVTX"
  echo "chainsaw: $(wc -l < out/chainsaw.jsonl) detections in $(( $(date +%s) - start ))s"
fi
if [ ! -s out/hayabusa.jsonl ]; then
  start=$(date +%s)
  HBIN=$(ls hayabusa/hayabusa-4.5.1-* | head -1)
  ( cd hayabusa && "./$(basename "$HBIN")" dfir-timeline -d "$EVTX" -w -q -K -N -Q -O -t jsonl -m medium -o "$CACHE/out/hayabusa.jsonl" >/dev/null )
  echo "hayabusa: $(wc -l < out/hayabusa.jsonl) detections in $(( $(date +%s) - start ))s"
fi
# the other Hayabusa outputs people have: default CSV with local time stamps, and -t json
# (indented objects one after another); incman must read both (review V3-m1, V3-m9)
if [ ! -s out/hayabusa.csv ]; then
  HBIN=$(ls hayabusa/hayabusa-4.5.1-* | head -1)
  ( cd hayabusa && "./$(basename "$HBIN")" dfir-timeline -d "$EVTX" -w -q -K -N -Q -m medium -o "$CACHE/out/hayabusa.csv" >/dev/null )
  ( cd hayabusa && "./$(basename "$HBIN")" dfir-timeline -d "$EVTX" -w -q -K -N -Q -O -t json -m medium -o "$CACHE/out/hayabusa.json" >/dev/null )
  echo "hayabusa csv: $(( $(wc -l < out/hayabusa.csv) - 1 )) rows; json: $(wc -c < out/hayabusa.json) bytes"
fi
ls -la out
