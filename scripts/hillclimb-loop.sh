#!/usr/bin/env bash
# Fast hill-climb loop. Runs the cheap, independent checks in parallel:
#   - agentic smoke matrix (Execution, 90 s / $0.25 per cell); always runs, and fails the loop
#     when Docker is unreachable (never a silent skip)
#   - typecheck
#
# Usage: scripts/hillclimb-loop.sh [--smoke|--full]
#   --smoke (default): agentic smoke; use between tweaks.
#   --full:            600 s agentic matrix; use once per batch.
#
# Env:
#   HILLCLIMB_OUT              output directory (default /tmp/hillclimb-loop-<timestamp>)
#   KOVO_DATA_DIR          model data dir (default $HOME/guardian-data)
#
# Agentic needs the docker group: run as
#   newgrp docker -c 'bash scripts/hillclimb-loop.sh'
( [ -z "${NODE_TEST_CONTEXT:-}" ] || exit 0; d="${KOVO_STATE_DIR:-${HOME:-}/.config/kovo}"; { mkdir -p "$d" && printf '%s"ts":"%s","host":"%s"}\n' '{"path":"scripts/hillclimb-loop.sh","repo":"kovo",' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(uname -n)" >>"$d/script-usage.jsonl"; } 2>/dev/null; printf '%s\n' '[stale-watch] scripts/hillclimb-loop.sh has no caller and is due for deletion; add a caller or "# @keep-rare: <reason>" to keep it' >&2 ) || :
set -uo pipefail

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
MODE="${1:---smoke}"
if [[ "$MODE" != "--smoke" && "$MODE" != "--full" ]]; then
  echo "usage: $0 [--smoke|--full]" >&2
  exit 2
fi
OUT="${HILLCLIMB_OUT:-/tmp/hillclimb-loop-$(date +%Y%m%d-%H%M%S)}"
DATA_DIR="${KOVO_DATA_DIR:-$HOME/guardian-data}"
mkdir -p "$OUT"

run() {
  local name="$1"; shift
  ( "$@" >"$OUT/$name.log" 2>&1; echo $? >"$OUT/$name.rc" ) &
}

if ! docker ps >/dev/null 2>&1; then
  echo "agentic: FAILED (docker socket unavailable; run under: newgrp docker -c 'bash scripts/hillclimb-loop.sh')" >"$OUT/agentic.log"
  echo 1 >"$OUT/agentic.rc"
elif [[ "$MODE" == "--full" ]]; then
  run agentic env KOVO_ALLOW_LOCAL_LAB=1 node "$ROOT/scripts/benchmark-agentic-matrix.ts" \
    --apps acme-saas,shopflow,opsportal --seeds 1 --modes white-box --budget-usd 2 \
    --max-duration-ms 600000 --concurrency 3 --data-dir "$DATA_DIR" --verifier docker --out-dir "$OUT/ag"
else
  run agentic env KOVO_ALLOW_LOCAL_LAB=1 node "$ROOT/scripts/benchmark-agentic-matrix.ts" \
    --apps acme-saas,shopflow,opsportal --seeds 1 --modes white-box --smoke \
    --concurrency 3 --data-dir "$DATA_DIR" --verifier docker --out-dir "$OUT/ag"
fi

run check npm run check --prefix "$ROOT"

wait

status=0
section() { printf '\n== %s ==\n' "$1"; }

section "agentic ($MODE)"
if [[ -f "$OUT/agentic.log" ]]; then
  grep -E 'TOTAL|confirmed=|workerFailureRate|inert=|FAILED' "$OUT/agentic.log" | tail -6
  [[ "$(cat "$OUT/agentic.rc" 2>/dev/null)" == "0" ]] || status=1
else
  echo "skipped"
fi

section "typecheck"
tail -3 "$OUT/check.log" 2>/dev/null || true
[[ "$(cat "$OUT/check.rc" 2>/dev/null)" == "0" ]] || status=1

printf '\nlogs: %s\n' "$OUT"
exit "$status"
