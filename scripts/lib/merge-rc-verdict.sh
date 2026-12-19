# shellcheck shell=bash
# Sourced by scripts/merge-stream.sh and scripts/lib/merge-early-layer1.sh: every gate / build / docker-fidelity /
# kernel-review / early Layer-1 exit of a merge-stream check becomes a branch verdict only through rc_verdict
# (scripts/lib/merge-infra-verdict.mts gateVerdict; QA 12c462955). Guarded by tests/merge-shell-verdict-guard.test.ts
# (a failure label beside a raw rc outside these helpers fails). fail_check / train_check_failed read merge-stream
# globals: t0, BASE_REF, BASE_SHA, MERGED_SHA, emit_result; train_check_failed sets TRAIN_ABORT_*.

# The trusted classifier beside this file (never the merged tree's copy, and independent of the sourcing script).
MERGE_RC_VERDICT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# rc_verdict <rc> <label>: THE child-exit classifier of every merge-stream check (scripts/lib/merge-infra-verdict.mts
# gateVerdict; QA 12c462955). Prints `conclusive` or `inconclusive <fault>: <detail>`: exit 75 (INFRA_FAULT / lease or
# queue timeout), 124, 126 / 127, > 128 (OOM kill, crash) and a missing rc named no verdict on the branch. A classifier
# that cannot run is inconclusive too (fail closed: retried, never blamed).
rc_verdict() {
  node "${MERGE_RC_VERDICT_DIR}/merge-infra-verdict.mts" rc-verdict "$1" "$2" 2>/dev/null \
    || echo "inconclusive no_verdict: ${2}: exit-status classifier did not run (rc=${1})"
}

# fail_check <rc> <fail_status> <what>: emit + exit for a failed single-branch merged-tree check. A conclusive exit is
# <fail_status> (GATE_FAILED / KERNEL_REVIEW_FAILED) relaying <rc>; an inconclusive one is GATE_UNAVAILABLE exit 75.
fail_check() {
  local rc="$1" fail_status="$2" what="$3" verdict elapsed
  elapsed=$(( $(date +%s) - t0 ))
  verdict="$(rc_verdict "$rc" "$what")"
  if [[ "$verdict" != "conclusive" ]]; then
    emit_result "GATE_UNAVAILABLE" "false" "${what} named no verdict (${verdict#inconclusive }); '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" \
      "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
    exit 75
  fi
  emit_result "$fail_status" "false" "${what} exited ${rc}; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" \
    "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit "$rc"
}

# train_check_failed <rc> <label> <what> <fail_suffix>: a failed merge-train tip check (always returns 1). Conclusive:
# `TRAIN_GATE FAIL [<label>]<fail_suffix>` verbatim (daemon/test parsers pin it; the caller ejects / bisects). Inconclusive: TRAIN_ABORT_STATUS=GATE_UNAVAILABLE (train exit 75, never eject).
train_check_failed() {
  local rc="$1" label="$2" what="$3" fail_suffix="$4" verdict
  verdict="$(rc_verdict "$rc" "$what")"
  if [[ "$verdict" != "conclusive" ]]; then
    TRAIN_ABORT_STATUS="GATE_UNAVAILABLE"
    TRAIN_ABORT_REASON="GATE_UNAVAILABLE: ${what} named no verdict for [${label}] (${verdict#inconclusive })"
    echo "TRAIN_GATE UNAVAILABLE [${label}] (${TRAIN_ABORT_REASON})" >&2
    return 1
  fi
  echo "TRAIN_GATE FAIL [${label}]${fail_suffix}" >&2
  return 1
}
