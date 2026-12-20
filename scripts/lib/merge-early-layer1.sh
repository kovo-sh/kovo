# shellcheck shell=bash
# Early parallel Layer-1 flip gate for integration promotions (C29-LATENCY S6). Sourced by scripts/merge-stream.sh.
#
# When a single-branch merge promotes an integration cutover — `--integration`, or a stream ref matching
# `agents/c*-cutover*` — AND the merged range touches `src/server/engine/**` or `src/server/core/budgets/**`,
# `bash scripts/verify-flip-gates.sh --layer1 --skip-build` (the hermetic Hostile Multi-Origin Black-Box + Workflow UI
# Durable Transcript E2E) starts in the merged tree IN PARALLEL with the fast gate, so Layer-1 regressions surface in
# the same merge instead of ~30m later in post-merge review. Its verdict is collected after the gate and fails the
# merge closed (`GATE_FAILED`, base untouched). Ordinary feature merges never match and stay on the <70s path.
#
# Placement: `LOCAL_GATE_DISABLED=1` (merge-stream.sh resolve_local_gate_state; merge-batch-landing.mts sets it from
# the compute-pool registry) means this host never builds or runs the legs: merge-batch-landing.mts
# `early-layer1-pool` runs them on a leased pool node at the merged sha and pulls back their exit codes + TAP, and this
# host only `--rescore`s them (the kernel / post-merge review backstops read this host's ledgers). No node placed, or
# no remote artifacts, is exit 75 -> EARLY_L1_REASON `GATE_UNAVAILABLE: ...` (retried; never a local run, never blame).
#
# Verdict class: a non-zero exit becomes GATE_FAILED only when rc_verdict (merge-rc-verdict.sh, sourced below) calls
# it conclusive; a local kill / timeout / spawn failure (137, 124, 127, 75, > 128) is GATE_UNAVAILABLE and returns 75
# (merge-stream.sh relays it: retried, never blame).
#
# Interface (all no-ops unless a run was started): early_layer1_start <base> <merged> <ref>, early_layer1_collect
# (rc of the Layer-1 run; on failure sets EARLY_L1_REASON and EARLY_L1_STATUS), early_layer1_abort (EXIT trap: kills
# the process group). EARLY_L1_STATUS is the ONE classification every caller emits: `GATE_UNAVAILABLE` (no verdict;
# retried, never blame) or `GATE_FAILED` (the legs ran and failed); callers never re-derive it from the rc or reason.

EARLY_L1_PID=""
EARLY_L1_DIR=""
EARLY_L1_REASON=""
EARLY_L1_STATUS=""
EARLY_L1_WHERE=""
EARLY_L1_UNAVAILABLE_RC=75
# verify-flip-gates.sh's own exit declaration (rc_verdict): its usage exit 2 / missing-prerequisite exit 3 name no verdict.
EARLY_L1_EXITS_REF="scripts/lib/merge-infra-verdict.mts#FLIP_GATES_EXITS"
# The trusted pool runner beside this file (never the merged tree's copy).
EARLY_L1_POOL_RUNNER="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/merge-batch-landing.mts"
# shellcheck source=merge-rc-verdict.sh
source "$(dirname "${BASH_SOURCE[0]}")/merge-rc-verdict.sh"
EARLY_L1_PATHS_RE='^src/server/(engine|core/budgets)/'
EARLY_L1_CUTOVER_RE='(^|/)agents/c[^/,]*-cutover'

# early_layer1_wanted <worktree> <base_sha> <merged_sha> <stream_ref>: 0 when this merge is an engine/budget
# integration promotion and the merged tree ships the flip-gate script.
early_layer1_wanted() {
  local wt="$1" base="$2" merged="$3" ref="$4"
  [[ "$merged" != "$base" && -f "${wt}/scripts/verify-flip-gates.sh" ]] || return 1
  if [[ "${INTEGRATION_PROMOTION:-0}" != "1" && ! "$ref" =~ $EARLY_L1_CUTOVER_RE ]]; then return 1; fi
  git -C "$wt" diff --name-only "${base}..${merged}" | grep -Eq "$EARLY_L1_PATHS_RE"
}

# early_layer1_start <base_sha> <merged_sha> <stream_ref>: launch Layer 1 in its own process group (idempotent).
early_layer1_start() {
  [[ -z "$EARLY_L1_PID" ]] || return 0
  early_layer1_wanted "$WORKTREE_DIR" "$1" "$2" "$3" || return 0
  local root="${KOVO_MERGE_LOG_DIR:-${KOVO_STATE_DIR:-${STATE_DIR}}/merge-logs}"
  mkdir -p "$root"
  EARLY_L1_DIR="$(mktemp -d "${root%/}/early-layer1-$(date +%Y%m%d-%H%M%S)-XXXXXX")"
  local runner=()
  command -v setsid >/dev/null 2>&1 && runner=(setsid -w)
  if [[ "${LOCAL_GATE_DISABLED:-0}" == "1" ]]; then
    EARLY_L1_WHERE="pool"
    "${runner[@]}" bash -c 'cd "$1" && node "$2" early-layer1-pool "$1" "$3" "$4" \
      && exec bash scripts/verify-flip-gates.sh --layer1 --rescore "$4" --out "$5"' \
      _ "$WORKTREE_DIR" "$EARLY_L1_POOL_RUNNER" "$2" "${EARLY_L1_DIR}/artifacts" "${EARLY_L1_DIR}/flip-gates.json" \
      >"${EARLY_L1_DIR}/layer1.log" 2>&1 </dev/null &
  else
    EARLY_L1_WHERE="local"
    local args=(--layer1 --artifacts "${EARLY_L1_DIR}/artifacts" --out "${EARLY_L1_DIR}/flip-gates.json")
    # --skip-build reuses the merged tree's build/ (prepare_build); without one the flip gate must build it itself.
    [[ -f "${WORKTREE_DIR}/build/server/server.js" ]] && args+=(--skip-build)
    "${runner[@]}" bash -c 'cd "$1" && shift && exec bash scripts/verify-flip-gates.sh "$@"' _ "$WORKTREE_DIR" "${args[@]}" \
      >"${EARLY_L1_DIR}/layer1.log" 2>&1 </dev/null &
  fi
  EARLY_L1_PID=$!
  say "== merge-stream: integration promotion touches engine/budgets; Layer-1 flip gate running in parallel" \
    "on ${EARLY_L1_WHERE} (${EARLY_L1_DIR})"
}

# early_layer1_collect: wait for the parallel Layer-1 run; returns its exit code (0 when none was started).
early_layer1_collect() {
  [[ -n "$EARLY_L1_PID" ]] || return 0
  local rc=0
  wait "$EARLY_L1_PID" || rc=$?
  EARLY_L1_PID=""
  if (( rc == 0 )); then
    say "== merge-stream: early Layer-1 flip gate PASS (${EARLY_L1_DIR}/flip-gates.json)"
    return 0
  fi
  if [[ "$EARLY_L1_WHERE" == pool ]] && (( rc == EARLY_L1_UNAVAILABLE_RC )); then
    local why
    why="$(grep -h '^EARLY_L1_UNAVAILABLE ' "${EARLY_L1_DIR}/layer1.log" 2>/dev/null | tail -n 1)" || true
    EARLY_L1_REASON="GATE_UNAVAILABLE: early Layer-1 flip gate: local node disabled and no pool node ran it"
    EARLY_L1_REASON+=" (${why#EARLY_L1_UNAVAILABLE }); log ${EARLY_L1_DIR}/layer1.log"
    EARLY_L1_STATUS="GATE_UNAVAILABLE"
    return "$rc"
  fi
  local verdict
  verdict="$(rc_verdict "$rc" "$EARLY_L1_EXITS_REF" "early Layer-1 flip gate on ${EARLY_L1_WHERE}")"
  if [[ "$verdict" != conclusive ]]; then
    EARLY_L1_STATUS="GATE_UNAVAILABLE"
    EARLY_L1_REASON="GATE_UNAVAILABLE: early Layer-1 flip gate named no verdict (${verdict#inconclusive });"
    EARLY_L1_REASON+=" log ${EARLY_L1_DIR}/layer1.log"
    return "$EARLY_L1_UNAVAILABLE_RC"
  fi
  EARLY_L1_STATUS="GATE_FAILED"
  EARLY_L1_REASON="early Layer-1 flip gate (verify-flip-gates.sh --layer1) exited ${rc}; artifacts ${EARLY_L1_DIR}"
  return "$rc"
}

# early_layer1_abort: EXIT-trap teardown — never leave a Layer-1 run behind on a gate failure or early exit.
early_layer1_abort() {
  [[ -n "${EARLY_L1_PID:-}" ]] || return 0
  kill -TERM -- "-${EARLY_L1_PID}" 2>/dev/null || kill -TERM "$EARLY_L1_PID" 2>/dev/null || true
  wait "$EARLY_L1_PID" 2>/dev/null || true
  EARLY_L1_PID=""
}
