# shellcheck shell=bash
# C31 W2 scoped strict typecheck lane for scripts/worker-gate.sh (sourced; needs ROOT, GATE_LOG_DIR, GATE_LOW_CPU,
# TSC_CACHE_DIR, bg_launch, watch_check, step, phase_record, phase_verdict, CHK_RC, FAILFAST_GRACE_S, FAILFAST_REASON).
#
# `node scripts/check-strict-scope.ts` runs as its OWN background job, in parallel with the main
# `tsc --noEmit --incremental`, so it adds ~0s to the critical path instead of lengthening the sequential
# static-checks runner. ONE node process runs both zero-error lanes:
#   - tsconfig.strict.json: zero errors + zero worker/analyzers leak (`.kovo/tsc-strict.tsbuildinfo`, ~3s warm);
#   - tsconfig.scripts.json: zero checkJs errors over clean leaf `.mjs` + `.mts` harness contracts
#     (`.kovo/tsc-scripts.tsbuildinfo`, ~0.5s).
#
# Warm seed (per lane): when the local buildinfo is missing or invalid it is seeded from its host cache
# (`$KOVO_STRICT_CACHE_FILE`, default `$TSC_CACHE_DIR/strict.tsbuildinfo`; `$KOVO_STRICT_SCRIPTS_CACHE_FILE`, default
# `$TSC_CACHE_DIR/strict-scripts.tsbuildinfo`) via scripts/lib/tsc-seed.mts (exact `.origin.json` re-anchoring, TS
# version check); every PASS atomically republishes each cache + sidecar. TypeScript re-validates each file's version
# hash, so a seed from another branch is only ever less warm, never wrong. The lane's `<buildinfo>.closure.json`
# verdict record travels with the seed: it is content-addressed (every program file, import resolution and input is
# re-digested before reuse), so a record from another branch or worktree is reused only for an identical closure.
#
# Auto-serialize: with GATE_LOW_CPU=1 (<=4 CPUs / CI) or MemAvailable < 12 GiB (`KOVO_STRICT_MIN_FREE_MB`), the job
# waits for the main tsc process to exit before starting, so two typecheckers never contend for CPU/RAM.
#
# The same job also runs `check-no-new-mjs.mts` (no new untyped `.mjs` under scripts/; down-only
# `scripts/mjs-legacy-baseline.json`).
#
# Fail closed: every input below is REQUIRED. A deleted baseline/tsconfig/checker is a FAIL line, never a silent skip.
#
# Interface: strict_scope_missing_inputs, strict_scope_launch [<tsc-pid>], strict_scope_report.
#
# Standalone entry (`bash scripts/lib/gate-strict-scope.sh`, cwd = the checkout root): the same strict_scope_job (seed,
# both checks, then the host seed refresh on PASS) for pre-enqueue and scripts/worker-self-check.sh
# (pre-enqueue-strict-scope.mts launches it). Exit 0 = PASS, 1 = FAIL, 75 = a check
# exited without a verdict (strict_scope_fold_rc); any other exit (a kill) names no verdict either.

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  set -uo pipefail
  STRICT_SCOPE_STANDALONE=1
  ROOT="$(pwd -P)"
  TSC_CACHE_DIR="${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}"
fi

STRICT_SCOPE_CACHE_FILE="${KOVO_STRICT_CACHE_FILE:-${TSC_CACHE_DIR:-${HOME}/.cache/kovo}/strict.tsbuildinfo}"
STRICT_SCOPE_LOCAL="${ROOT}/.kovo/tsc-strict.tsbuildinfo"
STRICT_SCOPE_SCRIPTS_CACHE_FILE="${KOVO_STRICT_SCRIPTS_CACHE_FILE:-${TSC_CACHE_DIR:-${HOME}/.cache/kovo}/strict-scripts.tsbuildinfo}"
STRICT_SCOPE_SCRIPTS_LOCAL="${ROOT}/.kovo/tsc-scripts.tsbuildinfo"
# One "<local buildinfo>|<host cache>" pair per lane run by check-strict-scope.ts.
STRICT_SCOPE_SEED_PAIRS=(
  "${STRICT_SCOPE_LOCAL}|${STRICT_SCOPE_CACHE_FILE}"
  "${STRICT_SCOPE_SCRIPTS_LOCAL}|${STRICT_SCOPE_SCRIPTS_CACHE_FILE}"
)
STRICT_SCOPE_SEED_MTS="$(dirname -- "${BASH_SOURCE[0]}")/tsc-seed.mts"
STRICT_SCOPE_MIN_FREE_MB="${KOVO_STRICT_MIN_FREE_MB:-12288}"
STRICT_SCOPE_LAUNCHED=0
STRICT_SCOPE_SERIAL=0
STRICT_SCOPE_WHY="parallel with tsc"

STRICT_SCOPE_REQUIRED_INPUTS=(
  scripts/check-strict-scope.ts tsconfig.strict.json tsconfig.scripts.json scripts/check-no-new-mjs.mts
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

# Copy a closure verdict record atomically (tmp + rename); records are content-addressed, so a stale one only misses.
strict_scope_copy_record() {
  local from="$1" to="$2"
  [[ -s "$from" ]] || return 0
  mkdir -p -- "$(dirname -- "$to")" && cp -- "$from" "$to.$$.tmp" && mv -f -- "$to.$$.tmp" "$to" \
    || { rm -f -- "$to.$$.tmp"; echo "strict-scope: closure record copy failed (${from} -> ${to})" >&2; }
}

# Install one lane's host seed into its local buildinfo when the local one is missing or invalid (keeps a valid
# local one), plus the lane's closure record when the worktree has none.
strict_scope_seed_lane() {
  local local_info="$1" cache="$2"
  [[ -f "$cache" ]] || return 0
  [[ -f "${local_info}.closure.json" ]] || strict_scope_copy_record "${cache}.closure.json" "${local_info}.closure.json"
  if [[ -f "$local_info" ]] && tsc_buildinfo_valid "$local_info"; then return 0; fi
  if node "$STRICT_SCOPE_SEED_MTS" install --root "$ROOT" --local "$local_info" "$cache" >/dev/null; then
    echo "strict-scope: seeded from $(basename -- "$cache")"
  else
    rm -f "$local_info"; echo "strict-scope: seed rejected for $(basename -- "$local_info") (cold run)"
  fi
}

strict_scope_seed() {
  local pair
  for pair in "${STRICT_SCOPE_SEED_PAIRS[@]}"; do strict_scope_seed_lane "${pair%%|*}" "${pair#*|}"; done
}

tsc_buildinfo_valid() {
  [[ -s "$1" ]] || return 1
  node -e '
    const fs = require("node:fs");
    const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (!d || typeof d !== "object" || !Array.isArray(d.fileNames) || d.fileNames.length === 0
        || typeof d.version !== "string" || d.version.length === 0) process.exit(1);
  ' "$1" 2>/dev/null
}

strict_scope_job() {
  local tsc_pid="${1:-}"
  if (( STRICT_SCOPE_SERIAL == 1 )) && [[ -n "$tsc_pid" ]]; then
    while kill -0 "$tsc_pid" 2>/dev/null; do sleep 0.2; done
  fi
  # Standalone runs print no plan line: a failure's first output line is its checker's own headline.
  [[ -z "$STRICT_SCOPE_WHY" ]] || echo "strict-scope: ${STRICT_SCOPE_WHY}"
  local missing
  missing="$(strict_scope_missing_inputs)"
  if [[ -n "$missing" ]]; then
    echo "strict-scope: FAIL required input(s) missing (restore them; the ratchet never skips silently): ${missing//$'\n'/ }" >&2
    return 1
  fi
  strict_scope_seed
  STRICT_SCOPE_JOB_RC=0
  # Flagless: both zero-error lanes (tsconfig.strict.json + tsconfig.scripts.json) in this ONE node process.
  node scripts/check-strict-scope.ts || strict_scope_fold_rc "$?"
  node scripts/check-no-new-mjs.mts || strict_scope_fold_rc "$?"
  return "$STRICT_SCOPE_JOB_RC"
}

# Fold one check's non-zero exit into STRICT_SCOPE_JOB_RC, worst first: 1 (FAIL on the tree) > 75 (INFRA) > 0.
# Only exit 1 is a verdict (STATIC_CHECK_EXITS); any other exit (2 = base-ref / baseline IO / crash, 128+N = a
# signal kill) names none, so the phase relays INFRA_FAULT_EXIT (75): inconclusive for pre-enqueue and INFRA for
# worker-gate.sh phase_verdict, never a FAIL blamed on the branch.
strict_scope_fold_rc() {
  if (( $1 == 1 )); then STRICT_SCOPE_JOB_RC=1
  elif (( STRICT_SCOPE_JOB_RC == 0 )); then
    echo "strict-scope: INFRA_FAULT a check exited $1 (no verdict; only exit 1 is a FAIL)" >&2
    STRICT_SCOPE_JOB_RC=75
  fi
}

strict_scope_launch() {
  strict_scope_plan
  bg_launch "$GATE_LOG_DIR/strict-scope.log" "$GATE_LOG_DIR/strict-scope.rc" strict_scope_job "${1:-}"
  watch_check strict-scope "scoped strict typecheck ratchet" "$BG_LAST_PID" "$GATE_LOG_DIR/strict-scope.rc"
  STRICT_SCOPE_LAUNCHED=1
}

# Atomically refresh each lane's host seed cache (+ `.origin.json` sidecar + closure record) from a valid local
# buildinfo.
strict_scope_promote() {
  local pair local_info cache
  for pair in "${STRICT_SCOPE_SEED_PAIRS[@]}"; do
    local_info="${pair%%|*}" cache="${pair#*|}"
    tsc_buildinfo_valid "$local_info" || continue
    if node "$STRICT_SCOPE_SEED_MTS" publish --root "$ROOT" --from "$local_info" --to "$cache"; then
      strict_scope_copy_record "${local_info}.closure.json" "${cache}.closure.json"
    else
      echo "strict-scope: host seed cache refresh failed (${cache})" >&2
    fi
  done
}

strict_scope_report() {
  (( STRICT_SCOPE_LAUNCHED == 1 )) || return 0
  local rc="${CHK_RC[strict-scope]:-}" rcf="$GATE_LOG_DIR/strict-scope.rc"
  [[ -n "$rc" ]] || { if [[ -s "$rcf" ]]; then rc="$(<"$rcf")"; else rc="ABORTED"; fi; }
  step "scoped strict typecheck ratchet (no worker/analyzers leak)"
  cat "$GATE_LOG_DIR/strict-scope.log" 2>/dev/null
  # Exit classified by worker-gate.sh phase_verdict (shared gateVerdict rc table): a kill / timeout / crash is INFRA.
  if phase_verdict "strict-scope typecheck ratchet" "$GATE_LOG_DIR/strict-scope.log" "$rcf.t" \
    "scoped strict typecheck ratchet (check-strict-scope.ts strict + scripts lanes / check-no-new-mjs.mts)" "$rc"; then
    strict_scope_promote
  fi
}

if (( ${STRICT_SCOPE_STANDALONE:-0} == 1 )); then
  STRICT_SCOPE_WHY=""
  strict_scope_job || exit "$?"
  strict_scope_promote
  exit 0
fi
