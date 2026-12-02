#!/usr/bin/env bash
# Download the pinned public tools, rules and sample logs for the real-use check.
# Nothing here is committed to the repository; everything goes to $CACHE.
#
#   scripts/realuse/fetch.sh [CACHE]      (default: ${TMPDIR:-/tmp}/incman-realuse)
#
# Pinned (checked 2026-12-02):
#   Chainsaw 2.18.1      WithSecureLabs/chainsaw   GPL-3.0   release asset sha256 below
#   SigmaHQ r2026-07-01  sigma_core.zip            DRL 1.1   release asset sha256 below
#   Chainsaw mapping     mappings/sigma-event-logs-all.yml at tag v2.18.1
#   Hayabusa 4.5.1       Yamato-Security/hayabusa  AGPL-3.0 (bundled rules: DRL 1.1)
#   EVTX-ATTACK-SAMPLES  sbousseaden, commit 4ceed2f4706daf601c212a8f91c113dd85349a2c, GPL-3.0
#                        (278 .evtx files, each checked against evtx-attack-samples.sha256)
# Re-running skips files that are already present and verified.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CACHE="${1:-${TMPDIR:-/tmp}/incman-realuse}"
mkdir -p "$CACHE/dl"
cd "$CACHE/dl"

case "$(uname -s)-$(uname -m)" in
  Darwin-arm64)  CS=chainsaw_aarch64-apple-darwin.zip;      CS_SHA=b097030a5a01a91a29c423e69601b6a78a1c979b33548d98596fa44f464b2e11
                 HB=hayabusa-4.5.1-mac-aarch64.zip;        HB_SHA=8cc1aa70e8e34ec8f5b6cf38619ff703a3c060c08b011a7ab0fb4df0a4a9ffbc ;;
  Darwin-x86_64) CS=chainsaw_x86_64-apple-darwin.zip;       CS_SHA=c005de5ac9d24e7a14971924ab91925413312ce711025d21caf03bef35964013
                 HB=hayabusa-4.5.1-mac-x64.zip;            HB_SHA=c29ab5d74d3694ca0befe99fca1a74f1d5a4a03bfb40ae3fd94f55860a048853 ;;
  Linux-x86_64)  CS=chainsaw_x86_64-unknown-linux-gnu.tar.gz; CS_SHA=903c993dcf43455992863437b0215e6d79a7746d6a362c50401ed3373073f901
                 HB=hayabusa-4.5.1-lin-x64-gnu.zip;        HB_SHA=ea4db143dd51320fb9a0a9344a42305755d15a264cc2167e4c2adf6fe0f38297 ;;
  *) echo "unsupported platform $(uname -s)-$(uname -m)" >&2; exit 2 ;;
esac

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
get() {  # url file sha256
  if [ -f "$2" ] && [ "$(sha "$2")" = "$3" ]; then echo "ok     $2"; return; fi
  curl -fsSL --retry 3 -o "$2.part" "$1"
  got="$(sha "$2.part")"
  if [ "$got" != "$3" ]; then echo "sha256 mismatch for $2: $got" >&2; rm -f "$2.part"; exit 1; fi
  mv "$2.part" "$2"; echo "fetched $2"
}

get "https://github.com/WithSecureLabs/chainsaw/releases/download/v2.18.1/$CS" "$CS" "$CS_SHA"
get "https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_core.zip" sigma_core.zip 45ccbd62cbf0d7ccca6f44eaa010f86bb24f082b5411c5e22c71907e7770ee46
get "https://raw.githubusercontent.com/WithSecureLabs/chainsaw/v2.18.1/mappings/sigma-event-logs-all.yml" sigma-event-logs-all.yml 7a8d08a56665520d9db22fa5399079571ba32f640e4ddbd61a824168b5061b71
get "https://github.com/Yamato-Security/hayabusa/releases/download/v4.5.1/$HB" "$HB" "$HB_SHA"

COMMIT=4ceed2f4706daf601c212a8f91c113dd85349a2c
EVTX="$CACHE/evtx/EVTX-ATTACK-SAMPLES-$COMMIT"
if [ ! -d "$EVTX" ]; then
  # codeload tarballs are not byte-stable over time, so the check is per extracted file
  curl -fsSL --retry 3 -o evtx.tar.gz "https://codeload.github.com/sbousseaden/EVTX-ATTACK-SAMPLES/tar.gz/$COMMIT"
  mkdir -p "$CACHE/evtx" && tar -xzf evtx.tar.gz -C "$CACHE/evtx"
fi
( cd "$EVTX" && if command -v sha256sum >/dev/null; then sha256sum -c --quiet "$HERE/evtx-attack-samples.sha256"; else shasum -a 256 -c --quiet "$HERE/evtx-attack-samples.sha256"; fi )
echo "ok     278 EVTX files match evtx-attack-samples.sha256"

mkdir -p "$CACHE/chainsaw" "$CACHE/sigma" "$CACHE/hayabusa"
[ -x "$CACHE/chainsaw/chainsaw/chainsaw" ] || { case "$CS" in *.zip) unzip -q -o "$CS" -d "$CACHE/chainsaw" ;; *) tar -xzf "$CS" -C "$CACHE/chainsaw" ;; esac; }
[ -d "$CACHE/sigma/rules" ] || unzip -q -o sigma_core.zip -d "$CACHE/sigma"
[ -d "$CACHE/hayabusa/rules" ] || unzip -q -o "$HB" -d "$CACHE/hayabusa"
chmod +x "$CACHE"/hayabusa/hayabusa-4.5.1-* "$CACHE/chainsaw/chainsaw/chainsaw"
echo "ready in $CACHE"
