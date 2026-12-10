# shellcheck shell=bash
# C31 W2 scoped strict typecheck lane for scripts/worker-gate.sh (sourced; needs ROOT, GATE_LOG_DIR, GATE_LOW_CPU,
# TSC_CACHE_DIR, bg_launch, watch_check, step, phase_record, rc_num, CHK_RC, FAILFAST_GRACE_S, FAILFAST_REASON).
#
# `node scripts/check-strict-scope.ts` (zero worker/analyzers leak + down-only per-file diagnostic ratchet over
# tsconfig.strict.json) runs as its OWN background job, in parallel with the main `tsc --noEmit --incremental`, so it
# adds ~0s to the critical path instead of lengthening the sequential static-checks runner (~2s warm / ~8s cold).
#
# Warm seed: when `.kovo/tsc-strict.tsbuildinfo` is missing or invalid it is seeded from the host cache
# (`$KOVO_STRICT_CACHE_FILE`, default `$TSC_CACHE_DIR/strict.tsbuildinfo`) via scripts/lib/tsc-seed.mts (exact
# `.origin.json` re-anchoring, TS version check); every PASS atomically republishes that cache + sidecar. TypeScript
# re-validates each file's version hash, so a seed from another branch is only ever less warm, never wrong.
#
# Auto-serialize: with GATE_LOW_CPU=1 (<=4 CPUs / CI) or MemAvailable < 12 GiB (`KOVO_STRICT_MIN_FREE_MB`), the job
# waits for the main tsc process to exit before starting, so two typecheckers never contend for CPU/RAM.
#
# The same job also runs the scripts lane: `check-strict-scope.ts --config tsconfig.scripts.json` (checkJs down-only
# ratchet over clean leaf `.mjs` + `.mts` harness contracts, `.kovo/tsc-scripts.tsbuildinfo`, ~0.5s) and
# `check-no-new-mjs.mts` (no new untyped `.mjs` under scripts/; down-only `scripts/mjs-legacy-baseline.json`).
#
# Fail closed: every input below is REQUIRED. A deleted baseline/tsconfig/checker is a FAIL line, never a silent skip.
#
# Interface: strict_scope_missing_inputs, strict_scope_launch [<tsc-pid>], strict_scope_report.

STRICT_SCOPE_CACHE_FILE="${KOVO_STRICT_CACHE_FILE:-${TSC_CACHE_DIR:-${HOME}/.cache/kovo}/strict.tsbuildinfo}"
STRICT_SCOPE_LOCAL="${ROOT}/.kovo/tsc-strict.tsbuildinfo"
STRICT_SCOPE_SEED_MTS="$(dirname -- "${BASH_SOURCE[0]}")/tsc-seed.mts"
STRICT_SCOPE_MIN_FREE_MB="${KOVO_STRICT_MIN_FREE_MB:-12288}"
STRICT_SCOPE_LAUNCHED=0
STRICT_SCOPE_SERIAL=0
STRICT_SCOPE_WHY="parallel with tsc"

STRICT_SCOPE_REQUIRED_INPUTS=(
  scripts/check-strict-scope.ts tsconfig.strict.json scripts/strict-scope-baseline.json
  tsconfig.scripts.json scripts/scripts-scope-baseline.json scripts/check-no-new-mjs.mts
)

# Prints each missing required input (one per line); empty output = all present.
strict_scope_missing_inputs() {
  local f
  for f in "${STRICT_SCOPE_REQUIRED_INPUTS[@]}"; do [[ -f "$f" ]] || printf '%s\n' "$f"; done
}

# Sets STRICT_SCOPE_SERIAL / STRICT_SCOPE_WHY from the low-CPU guard and currently available RAM.
strict_scope_plan() {
  local avail
  avail="$(sed -n 's/^MemAvailable:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' /proc/meminfo 2>/dev/null | head -1)"
  [[ "$avail" =~ ^[0-9]+$ ]] && avail=$(( avail / 1024 ))
  if (( ${GATE_LOW_CPU:-0} == 1 )); then
    STRICT_SCOPE_SERIAL=1; STRICT_SCOPE_WHY="serialized after tsc: low-cpu guard"
  elif [[ "$avail" =~ ^[0-9]+$ ]] && (( avail < STRICT_SCOPE_MIN_FREE_MB )); then
    STRICT_SCOPE_SERIAL=1; STRICT_SCOPE_WHY="serialized after tsc: MemAvailable ${avail}MB < ${STRICT_SCOPE_MIN_FREE_MB}MB"
  fi
}

# Install the host seed into the local buildinfo when the local one is missing or invalid (keeps a valid local one).
strict_scope_seed() {
  [[ -f "$STRICT_SCOPE_CACHE_FILE" ]] || return 0
  if [[ -f "$STRICT_SCOPE_LOCAL" ]] && tsc_buildinfo_valid "$STRICT_SCOPE_LOCAL"; then return 0; fi
  if node "$STRICT_SCOPE_SEED_MTS" install --root "$ROOT" --local "$STRICT_SCOPE_LOCAL" "$STRICT_SCOPE_CACHE_FILE" >/dev/null; then
    echo "strict-scope: seeded from $(basename -- "$STRICT_SCOPE_CACHE_FILE")"
  else
    rm -f "$STRICT_SCOPE_LOCAL"; echo "strict-scope: seed rejected (cold run)"
  fi
}

strict_scope_job() {
  local tsc_pid="${1:-}"
  if (( STRICT_SCOPE_SERIAL == 1 )) && [[ -n "$tsc_pid" ]]; then
    while kill -0 "$tsc_pid" 2>/dev/null; do sleep 0.2; done
  fi
  echo "strict-scope: ${STRICT_SCOPE_WHY}"
  local missing
  missing="$(strict_scope_missing_inputs)"
  if [[ -n "$missing" ]]; then
    echo "strict-scope: FAIL required input(s) missing (restore them; the ratchet never skips silently): ${missing//$'\n'/ }" >&2
    return 1
  fi
  strict_scope_seed
  local rc=0
  node scripts/check-strict-scope.ts || rc=1
  node scripts/check-strict-scope.ts --config tsconfig.scripts.json --baseline scripts/scripts-scope-baseline.json || rc=1
  node scripts/check-no-new-mjs.mts || rc=1
  return "$rc"
}

strict_scope_launch() {
  strict_scope_plan
  bg_launch "$GATE_LOG_DIR/strict-scope.log" "$GATE_LOG_DIR/strict-scope.rc" strict_scope_job "${1:-}"
  watch_check strict-scope "scoped strict typecheck ratchet" "$BG_LAST_PID" "$GATE_LOG_DIR/strict-scope.rc"
  STRICT_SCOPE_LAUNCHED=1
}

# Atomically refresh the host seed cache (+ `.origin.json` sidecar) from a valid local buildinfo.
strict_scope_promote() {
  tsc_buildinfo_valid "$STRICT_SCOPE_LOCAL" || return 0
  node "$STRICT_SCOPE_SEED_MTS" publish --root "$ROOT" --from "$STRICT_SCOPE_LOCAL" --to "$STRICT_SCOPE_CACHE_FILE" \
    || echo "strict-scope: host seed cache refresh failed (${STRICT_SCOPE_CACHE_FILE})" >&2
}

strict_scope_report() {
  (( STRICT_SCOPE_LAUNCHED == 1 )) || return 0
  local rc="${CHK_RC[strict-scope]:-}" rcf="$GATE_LOG_DIR/strict-scope.rc"
  [[ -n "$rc" ]] || { if [[ -s "$rcf" ]]; then rc="$(<"$rcf")"; else rc="ABORTED"; fi; }
  step "scoped strict typecheck ratchet (no worker/analyzers leak)"
  cat "$GATE_LOG_DIR/strict-scope.log" 2>/dev/null
  if [[ "$rc" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): strict-scope did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2
    fail=1
    phase_record ABORTED "strict-scope typecheck ratchet" "$GATE_LOG_DIR/strict-scope.log" "$rcf.t"
  elif (( $(rc_num "$rc") != 0 )); then
    echo "FAILED: scoped strict typecheck ratchet (check-strict-scope.ts [--config tsconfig.scripts.json] / check-no-new-mjs.mts)" >&2
    fail=1
    phase_record FAIL "strict-scope typecheck ratchet" "$GATE_LOG_DIR/strict-scope.log" "$rcf.t"
  else
    phase_record PASS "strict-scope typecheck ratchet (${STRICT_SCOPE_WHY})" "" "$rcf.t"
    strict_scope_promote
  fi
}
