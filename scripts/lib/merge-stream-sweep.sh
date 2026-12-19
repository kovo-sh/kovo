# shellcheck shell=bash
# Sourced by scripts/merge-stream.sh (QA aa7824a8a): a scoped merged-tree gate PASS owes the post-merge full sweep
# exactly like merge-batch's (merge-batch-default-gate.mts `markScopedGatePass` + merge-batch-landing.mts
# `scheduleFullSweepAfterLanding`, via scripts/lib/merge-stream-sweep-mark.mts). A custom (hermetic) --gate-cmd and a
# dry run never mark (merge-batch `sweepMarks`). Reads merge-stream globals: SCRIPT_DIR, REPO_ROOT, STATE_DIR,
# BASE_REF, GATE_CMD, DEFAULT_GATE_CMD, DRY_RUN, RUN_TMPDIR / TMPDIR.

# GATE_LOG: the current merged-tree gate's combined output (local or remote), '' when no sweep mark applies.
GATE_LOG=""

# gate_log_begin: a fresh, empty GATE_LOG for the next gate attempt (or '' when no sweep mark applies).
gate_log_begin() {
  gate_log_drop
  [[ "$GATE_CMD" == "$DEFAULT_GATE_CMD" ]] && (( DRY_RUN == 0 )) || return 0
  # Unlogged gate (/dev/null): its lane reads `unknown`, so the tip is still marked (fail closed: the sweep is owed).
  GATE_LOG="$(mktemp "${RUN_TMPDIR:-${TMPDIR:-/tmp}}/kovo-merge-gate-XXXXXX")" || GATE_LOG=/dev/null
}

# gate_log_drop: delete GATE_LOG (merge-stream cleanup and every new attempt).
gate_log_drop() {
  [[ -z "$GATE_LOG" || "$GATE_LOG" == /dev/null ]] || rm -f "$GATE_LOG" >/dev/null 2>&1 || true
  GATE_LOG=""
}

# gate_logged <cmd...>: run <cmd>, also appending its combined output to GATE_LOG; returns <cmd>'s exit.
gate_logged() {
  if [[ -z "$GATE_LOG" ]]; then
    "$@"
    return
  fi
  "$@" 2>&1 | tee -a "$GATE_LOG"
  return "${PIPESTATUS[0]}"
}

# sweep_mark_gate_pass <base_sha> <tip_sha>: after a gate PASS, mark <tip_sha> SCOPED_GATE unless GATE_LOG proves the
# full fast lane. Non-zero: the mark could not be written; the caller reports the gate unavailable (never lands).
sweep_mark_gate_pass() {
  [[ -n "$GATE_LOG" && "$2" != "$1" ]] || return 0
  node "${SCRIPT_DIR}/lib/merge-stream-sweep-mark.mts" mark --repo "$REPO_ROOT" --tip "$2" --base "$1" \
    --state-dir "$STATE_DIR" --log "$GATE_LOG" >&2
}

# sweep_schedule_landed <sha>: BASE_REF fast-forwarded to <sha>: ledger + spawn the sweep a marked tip owes. Never
# fails the landing (the ledgered obligation is retried by the next runner).
sweep_schedule_landed() {
  [[ -n "$GATE_LOG" ]] || return 0
  node "${SCRIPT_DIR}/lib/merge-stream-sweep-mark.mts" landed --repo "$REPO_ROOT" --base-ref "$BASE_REF" \
    --sha "$1" >&2 || echo "merge-stream: warning: post-merge full sweep scheduling for ${1:0:8} failed" >&2
}
