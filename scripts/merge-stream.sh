#!/usr/bin/env bash
# @coord-callable: enqueue verified branch onto merge train
# Merged-tree fast merge queue (`R2-03`, plans/claude_quality_2.md §3) + batched merge train (VELOCITY c).
#
# Merges a stream branch/commit onto a detached worktree at `<base>` (default: `main`), runs the
# fast (<60s) `scripts/worker-gate.sh` on the MERGED TREE (including docs/tests-only branches),
# fast-forwards `<base>` ONLY on PASS, and refuses merges while an external red-main lock file
# exists unless `--clear-red-lock` is passed and the merged tree passes.
#
# Warm merge slots reuse flock-guarded worktrees and their .kovo/ caches. When slots are unavailable,
# the script uses a temporary worktree.
#
# Merge trains classify branches in parallel, then build and gate the combined tip. A failed gate
# bisects the train, gating each subset before landing or ejecting it. The train exits 0 only when
# every requested branch is in the base.
#
# Quiet output (default): progress, build, gate, and kernel-review output go to a log file OUTSIDE the
# repo (`$KOVO_MERGE_LOG_DIR`, default `${KOVO_STATE_DIR:-<gate state dir>}/merge-logs/`);
# only the final `merge-stream: <STATUS> (...)` line (plus `log=<path>`, and on failure the first failing
# test file + the last <= 15 log lines) reaches stdout/stderr. That final status line (with `elapsed=Ns`)
# is also appended to the log for telemetry collectors. `--verbose` restores full streaming.
#
# Usage:
#   scripts/merge-stream.sh <branch-or-commit> [options]
#   scripts/merge-stream.sh --train <b1> <b2> ... [options]
#   scripts/merge-stream.sh --clear-red-lock [--base <ref>]
#   scripts/merge-stream.sh --set-red-lock [reason]
#
# Options:
#   --base <ref>             Target base branch to merge onto (default: main)
#   --train                  Batched merge train: all positional args are branches, in order
#   --dry-run                Merge + run gate on merged tree, do NOT fast-forward base branch
#   --clear-red-lock         Waive the red-main lock observed at preflight (inode+content); removes it ONLY on PASS
#   --clear-red-lock-if <lockId|none>
#                            As --clear-red-lock, but waive only the lock carrying this id (`token` of
#                            main-red-lock-ownership.mts); `none`: the caller saw no lock, so any lock on disk blocks
#   --set-red-lock [reason]  Create external red-main lock file and exit 0
#   --gate-cmd <cmd>         Override gate command (default: bash scripts/worker-gate.sh)
#   --skip-ci-check          Skip querying GitHub Actions verify.yml status via gh (a warning only: never locks/blocks)
#   --skip-kernel-review     Skip independent kernel review lane check (unit tests only)
#   --no-warm-slot           Use a throw-away mktemp worktree instead of a warm merge slot
#   --merge-lock <dir|off>   Shared merge lock (default: <git-common-dir>/kovo-dispatch-merge.lock)
#   --remote-gate <mode>     auto | local | <host> (default: auto for the default gate, else local).
#                            auto prefers a healthy local node, then asks the pool scheduler for a gate host.
#                            Remote gates use git bundle + scp and renew their placement lease while running.
#                            Auto falls back to local on unavailable placement or unreachable remote hosts, never where
#                            `local` is disabled or node_modules is missing: there that is GATE_UNAVAILABLE (exit 75).
#                            KOVO_POOL_OFF=1: auto and the default stay local.
#   --full                   Force full gate (disables narrow-diff scoping via KOVO_GATE_FULL=1)
#   --integration            Integration promotion: an engine/budgets diff (as for `agents/c*-cutover*` refs) runs
#                            verify-flip-gates.sh --layer1 in parallel with the gate (scripts/lib/merge-early-layer1.sh)
#   --push                   After a PASS fast-forward of <base>: push <base> to origin through lib/public-push.mts
#                            (non-fatal warning on failure; the local landing stands). Never on --dry-run or a failed
#                            gate. Implies --check-push.
#   --check-push             <base> is pushed after this landing: read its new commits for private content before <base>
#                            moves. A find is PRIVATE_CONTENT (exit 1), a check that cannot run PRIVATE_UNCHECKED
#                            (exit 75: no verdict on the branch); either way <base> stays where it is.
#   --sync-warm-farm         After a PASS fast-forward: `bash scripts/sync-warm-farm.sh --ref <base>` (blocking,
#                            incremental bundle; offline host / sync failure = non-fatal warning)
#   --json                   Emit machine-readable JSON summary to stdout
#   --merge-priority <lane>  Merge-train ticket lane (critical|high|normal|low; merge-train landing only)
#   --drum <id>              Value-stream drum the high ticket feeds (needs --merge-priority high; merge-train
#                            landing only). Without it, a Proof-GT funnel branch auto-tags drum=proof_gt_ceiling
#                            while that drum is active (scripts/lib/merge-train-drum-autotag.mts)
#   --verbose                Stream progress/gate output to the terminal (default: quiet, logged to a file)
#   -h, --help               Show usage
#
# Environment:
#   (state dir)              main-red.lock dir: scripts/lib/kovo-state-dir.mts `gate` (the one resolver)
#   KOVO_MERGE_REMOTE_GATE   Override --remote-gate default (auto | local | <host>)
#   KOVO_GATE_LOCAL_FIRST   Prefer healthy local headroom in auto mode (default: 1)
#   KOVO_REMOTE_REPO_DIR     Remote repo directory for remote-gate (default: ~/guardian-lab/repo)
#   KOVO_MERGE_GATE_PLACE_WAIT_SEC  Bounded wait for a remote placement on transient capacity waits (default: 120)
#   KOVO_MERGE_GATE_PLACE_POLL_SEC  Re-pick interval during that wait (default: 15)
#   KOVO_MERGE_GATE_LEASE_RENEW_SEC Merge-gate lease heartbeat while a remote gate runs (default: 60; TTL is 5 min)
#   KOVO_MERGE_SKIP_CI_CHECK Set to 1 to skip GitHub Actions verify.yml check
#   KOVO_MERGE_SKIP_KERNEL_REVIEW Set to 1 to skip kernel review lane check (unit tests only)
#   KOVO_MERGE_WARM_SLOTS    1 = always use warm slots, 0 = never; default auto (on when the gate
#                            command is the default worker-gate.sh and node_modules exists)
#   KOVO_MERGE_SLOTS_DIR     Warm slot root (default: ${XDG_CACHE_HOME:-$HOME/.cache}/kovo/merge-slots)
#   KOVO_MERGE_SLOT_COUNT    Number of warm slots per repo (default: 2)
#   KOVO_GATE_FULL           Set to 1 to force full gate (disables narrow-diff scoping)
#   KOVO_TSC_CACHE_DIR       Host seed cache dir for incremental tsc (default: $HOME/.cache/kovo)
#   KOVO_TSC_CACHE_FILE      Host seed cache file override (default: $KOVO_TSC_CACHE_DIR/main.tsbuildinfo)
#   KOVO_GH_BIN              Override gh CLI binary (default: gh)
#   KOVO_TMPDIR              Preferred temp root when TMPDIR is unset/empty (default: $HOME/guardian-bench-tmp if writable)
#   KOVO_MERGE_STREAM_VERBOSE Set to 1 for --verbose (full output on the terminal)
#   KOVO_MERGE_STREAM_DIRECT Set to 1 by the merge-train consumer: run in place (default for a plain <branch>
#                            onto main: enqueue onto the coalescing merge train via scripts/lib/merge-train-land.mts)
#   KOVO_MERGE_LOG_DIR       Quiet-mode log dir (default: ${KOVO_STATE_DIR:-<gate state dir>}/merge-logs)
#   KOVO_MERGE_BASE_MOVED_RETRIES  Single-branch BASE_MOVED auto-retries (0|1, default 1; capped at 1)
#   KOVO_REF_LOCK_WAIT_SEC   Max wait for the ref-update flock (default: 10)
#   KOVO_MERGE_LOCK_DIR      Override --merge-lock (dir | off)
#   KOVO_MERGE_LOCK_WAIT_SEC Max wait for the merge-train queue lock and the shared merge lock, each (default: 3600)
#   KOVO_QUEUE_LOCK_TOKEN    Queue lock lease `{ lockPath, pid, nonce }` its holder hands to
#                            exactly one child (kovo-dispatch-merge-lock.mjs `QUEUE_LOCK_TOKEN_ENV`); consumed at startup
#   KOVO_MERGE_LOCK_TOKEN    Merge lock lease `{ lockDir, pid, nonce }` its holder hands to exactly one child
#                            (kovo-dispatch-merge-lock.mjs `mergeLockTokenEnv`); consumed at startup, and the lock is
#                            inherited only while it names the live owner exactly (process ancestry never counts)
#   KOVO_SERIALIZE_MAIN_GATE  Take the merge lock before reading the candidate base (default: 1 on main, 0 elsewhere)
#   KOVO_DEFER_RED_LOCK_CLEAR With --clear-red-lock: bypass main-red.lock but leave it on disk (caller clears after push)
#   KOVO_NO_REMOTE_SYNC      Set to 1 to skip the post-landing scripts/sync-remote-main.mjs --async hook
#   KOVO_MERGE_AUTO_PUSH     Set to 1 for --push
#   KOVO_MERGE_AUTO_SYNC_FARM Set to 1 for --sync-warm-farm
#   KOVO_SYNC_WARM_FARM_BIN  Override the --sync-warm-farm script (default: scripts/sync-warm-farm.sh)
#   KOVO_WARM_FARM_HOST      Single host for --sync-warm-farm (unset: sync-warm-farm.sh --all-pool, every headless node)
#
# Concurrency: main gates take the merge-train queue lock (the <state-dir> consumer flock, the flock
# merge-queue-daemon / rolling merge-batch cycles hold while gating + landing) and then the
# dispatcher-compatible mkdir lock before building the candidate, so merge-batch pauses landing meanwhile.
# Speculative gates acquire both only to land. The short ref-update flock checks for outside movement
# before stamping and advancing the base. A single-branch BASE_MOVED retry carries both locks
# across exec to gate again on the latest base. A held queue lock (the daemon's) is inherited only through an explicit
# KOVO_QUEUE_LOCK_TOKEN lease, the merge lock only through KOVO_MERGE_LOCK_TOKEN (ancestry never confers ownership).
set -euo pipefail
# Train merges never replay git-rerere resolutions (same override as trainGitEnv in lib/merge-batch-landing.mts).
export "GIT_CONFIG_KEY_${GIT_CONFIG_COUNT:-0}=rerere.enabled" "GIT_CONFIG_VALUE_${GIT_CONFIG_COUNT:-0}=false" "GIT_CONFIG_COUNT=$(( ${GIT_CONFIG_COUNT:-0} + 1 ))"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="${SCRIPT_DIR}/$(basename "${BASH_SOURCE[0]}")"
# shellcheck source=lib/merge-early-layer1.sh
source "${SCRIPT_DIR}/lib/merge-early-layer1.sh"
# shellcheck source=lib/gate-build-reuse.sh
source "${SCRIPT_DIR}/lib/gate-build-reuse.sh"
# shellcheck source=lib/merge-rc-verdict.sh
source "${SCRIPT_DIR}/lib/merge-rc-verdict.sh"
# shellcheck source=lib/merge-stream-sweep.sh
source "${SCRIPT_DIR}/lib/merge-stream-sweep.sh"
INTEGRATION_PROMOTION=0
ORIG_ARGS=("$@")
MAX_BASE_MOVED_RETRIES=1
BASE_MOVED_RETRIES="${KOVO_MERGE_BASE_MOVED_RETRIES:-$MAX_BASE_MOVED_RETRIES}"
[[ "$BASE_MOVED_RETRIES" =~ ^[0-9]+$ ]] || BASE_MOVED_RETRIES="$MAX_BASE_MOVED_RETRIES"
(( BASE_MOVED_RETRIES <= MAX_BASE_MOVED_RETRIES )) || BASE_MOVED_RETRIES="$MAX_BASE_MOVED_RETRIES"
# Elapsed time survives a BASE_MOVED re-exec (internal; never set by callers).
RETRY_T0="${_KOVO_MERGE_STREAM_T0:-}"
unset _KOVO_MERGE_STREAM_T0
# Merge lock carried across a BASE_MOVED re-exec (internal; the exec keeps the owning PID).
MERGE_LOCK_CARRIED="${_KOVO_MERGE_LOCK_OWNED:-}"
MERGE_LOCK_NONCE="${_KOVO_MERGE_LOCK_NONCE:-}"
unset _KOVO_MERGE_LOCK_OWNED _KOVO_MERGE_LOCK_NONCE
# Merge lock lease handed to THIS process (KOVO_MERGE_LOCK_TOKEN): consumed here so no gate subprocess inherits it;
# acquire_merge_lock honors it only when it names the live owner exactly (kept to re-carry across a BASE_MOVED exec).
MERGE_LOCK_LEASE="${KOVO_MERGE_LOCK_TOKEN:-}"
unset KOVO_MERGE_LOCK_TOKEN
MERGE_LOCK_DIR="${KOVO_MERGE_LOCK_DIR:-}"
MERGE_LOCK_PATH=""   # resolved merge-lock directory ("" = disabled)
MERGE_LOCK_STATE=""  # "" (not held) | owned (we created it; released on exit) | inherited (lease from its holder)
if [[ -n "$MERGE_LOCK_CARRIED" && -n "$MERGE_LOCK_NONCE" ]]; then
  MERGE_LOCK_PATH="$MERGE_LOCK_CARRIED"
  MERGE_LOCK_STATE="owned"
fi
# Merge-train queue lock holder carried across a BASE_MOVED re-exec (internal; see acquire_queue_lock).
QUEUE_LOCK_HOLDER="${_KOVO_QUEUE_LOCK_HOLDER:-}"
QUEUE_LOCK_STATE=""  # "" (not held) | pending (holder waiting) | owned (our holder process) | inherited (lease)
# Queue lock lease handed to THIS process (KOVO_QUEUE_LOCK_TOKEN): consumed here so no gate subprocess inherits it;
# acquire_queue_lock honors it only when it names the live flock holder exactly (re-carried across a BASE_MOVED exec).
QUEUE_LOCK_LEASE="${KOVO_QUEUE_LOCK_TOKEN:-}"
unset KOVO_QUEUE_LOCK_TOKEN
QUEUE_LOCK_READY=""  # holder handshake file while pending; removed by release_queue_lock on any exit path
QUEUE_LOCK_WAIT_S=0
LANDING_LOCK_REASON=""
unset _KOVO_QUEUE_LOCK_HOLDER
if [[ "$QUEUE_LOCK_HOLDER" =~ ^[0-9]+$ ]] && kill -0 "$QUEUE_LOCK_HOLDER" 2>/dev/null; then
  QUEUE_LOCK_STATE="owned"
else
  QUEUE_LOCK_HOLDER=""
fi
# release_merge_lock: remove the merge lock ONLY when this process created it (never an inherited one).
release_merge_lock() {
  if [[ "$MERGE_LOCK_STATE" == "owned" && -n "$MERGE_LOCK_PATH" ]]; then
    node "${SCRIPT_DIR}/lib/kovo-dispatch-merge-lock.mjs" release "$MERGE_LOCK_PATH" "$$" "$MERGE_LOCK_NONCE" || true
  fi
  MERGE_LOCK_STATE=""
  MERGE_LOCK_NONCE=""
  [[ -z "${QUEUE_LOCK_STATE:-}" ]] || release_queue_lock
  return 0
}
# release_merge_gate_lease: release the merge-gate placement lease recorded by resolve_remote_gate_host
# (the $(...) subshell cannot set globals, so the leaseId round-trips via MERGE_GATE_LEASE_FILE).
# Idempotent; a missed release is still pruned by pool-leases once this PID ($$) exits.
release_merge_gate_lease() {
  stop_merge_gate_heartbeat
  [[ -n "${MERGE_GATE_LEASE_FILE:-}" && -f "$MERGE_GATE_LEASE_FILE" ]] || return 0
  local id=""
  id="$(head -n1 "$MERGE_GATE_LEASE_FILE" 2>/dev/null || true)"
  rm -f -- "$MERGE_GATE_LEASE_FILE" >/dev/null 2>&1 || true
  if [[ -n "$id" && -f "${POOL_SCHEDULER:-}" ]] && command -v node >/dev/null 2>&1; then
    node "$POOL_SCHEDULER" release --lease-id "$id" >/dev/null 2>&1 || true
  fi
  return 0
}
# start_merge_gate_heartbeat: while a gate runs, renew the merge-gate lease every
# KOVO_MERGE_GATE_LEASE_RENEW_SEC (default 60s; the lease TTL is 5 min, a remote gate 10-20 min) in a
# background loop. A lease that is gone (renew exit 3 / not_found) is logged once and the loop stops; the
# gate itself is never failed. stop_merge_gate_heartbeat (also run by release_merge_gate_lease, so every
# EXIT trap path) kills the loop and its sleep, so no loop outlives the gate.
MERGE_GATE_HEARTBEAT_PID=""
start_merge_gate_heartbeat() {
  stop_merge_gate_heartbeat
  local id="" every="${KOVO_MERGE_GATE_LEASE_RENEW_SEC:-60}"
  [[ "$every" =~ ^[1-9][0-9]*$ ]] || every=60
  [[ -n "${MERGE_GATE_LEASE_FILE:-}" && -f "$MERGE_GATE_LEASE_FILE" ]] && id="$(head -n1 "$MERGE_GATE_LEASE_FILE" 2>/dev/null || true)"
  [[ -n "$id" && -f "${POOL_SCHEDULER:-}" ]] || return 0
  (
    trap - EXIT
    set +e
    sp=""
    trap '[[ -n "$sp" ]] && kill "$sp" 2>/dev/null; exit 0' TERM INT HUP
    while kill -0 "$$" 2>/dev/null; do
      sleep "$every" & sp=$!
      wait "$sp"; sp=""
      out="$(node "$POOL_SCHEDULER" renew --lease-id "$id" 2>/dev/null)"; rc=$?
      if (( rc == 3 )) || [[ "$out" == *not_found* ]]; then
        echo "merge-stream: lease heartbeat stopped: lease ${id} not_found (expired or pruned); gate continues" >&2
        exit 0
      elif (( rc != 0 )); then
        echo "merge-stream: lease heartbeat renew failed lease=${id} rc=${rc}; retrying in ${every}s" >&2
      fi
    done
  ) >/dev/null &
  MERGE_GATE_HEARTBEAT_PID=$!
  return 0
}
stop_merge_gate_heartbeat() {
  [[ -n "${MERGE_GATE_HEARTBEAT_PID:-}" ]] || return 0
  kill "$MERGE_GATE_HEARTBEAT_PID" >/dev/null 2>&1 || true
  wait "$MERGE_GATE_HEARTBEAT_PID" >/dev/null 2>&1 || true
  MERGE_GATE_HEARTBEAT_PID=""
  return 0
}
trap 'release_merge_gate_lease; release_merge_lock' EXIT
DEFAULT_GATE_CMD="bash scripts/worker-gate.sh"
# Each check's OWN exit declaration (`scripts/<module>#<EXPORT>`, read by rc_verdict from the trusted tree): an exit
# outside a check's declared verdict set (worker-gate's setup exit 2, a thrown CLI) is GATE_UNAVAILABLE, never blame.
WORKER_GATE_EXITS_REF="scripts/lib/merge-infra-verdict.mts#WORKER_GATE_EXITS"
NPM_BUILD_EXITS_REF="scripts/lib/merge-infra-verdict.mts#NPM_BUILD_EXITS"
NODE_TEST_EXITS_REF="scripts/lib/merge-infra-verdict.mts#NODE_TEST_EXITS"
KERNEL_REVIEW_EXITS_REF="scripts/lib/merge-train-kernel-review.mts#TRAIN_KERNEL_REVIEW_EXITS"
UNLANDED_UPSTREAM_EXITS_REF="scripts/lib/unlanded-upstream-guard.mts#UNLANDED_UPSTREAM_EXITS"
MANIFEST_CONFLICT_EXITS_REF="scripts/lib/merge-train-manifest-conflict.mts#MANIFEST_CONFLICT_EXITS"
BASE_REF="main"
STREAM_REF=""
TRAIN=0
TRAIN_REFS=()
DRY_RUN=0
CLEAR_RED_LOCK=0
CLEAR_RED_LOCK_IF=""
SET_RED_LOCK=0
SET_RED_REASON=""
SKIP_CI_CHECK="${KOVO_MERGE_SKIP_CI_CHECK:-0}"
SKIP_KERNEL_REVIEW="${KOVO_MERGE_SKIP_KERNEL_REVIEW:-0}"
FORCE_FULL_GATE="${KOVO_GATE_FULL:-0}"
JSON_OUT=0
MERGE_PRIORITY=""
DRUM_ID=""
VERBOSE="${KOVO_MERGE_STREAM_VERBOSE:-0}"
[[ "$VERBOSE" == "1" ]] || VERBOSE=0
WARM_SLOTS_MODE="${KOVO_MERGE_WARM_SLOTS:-auto}"
REMOTE_GATE_MODE="${KOVO_MERGE_REMOTE_GATE:-}"
REMOTE_REPO_DIR="${KOVO_REMOTE_REPO_DIR:-}"
POOL_SCHEDULER="${KOVO_POOL_SCHEDULER_BIN:-${SCRIPT_DIR}/pool-scheduler.mjs}"
GATE_CMD="$DEFAULT_GATE_CMD"
GH_BIN="${KOVO_GH_BIN:-gh}"
AUTO_PUSH="${KOVO_MERGE_AUTO_PUSH:-0}"
[[ "$AUTO_PUSH" == "1" ]] || AUTO_PUSH=0
CHECK_PUSH=0
AUTO_SYNC_FARM="${KOVO_MERGE_AUTO_SYNC_FARM:-0}"
[[ "$AUTO_SYNC_FARM" == "1" ]] || AUTO_SYNC_FARM=0
# Consumed: never let the gate, child tests, or hermetic temp-repo merge-streams inherit the opt-ins.
unset KOVO_MERGE_AUTO_PUSH KOVO_MERGE_AUTO_SYNC_FARM
HOOK_NOTES=""  # post_landing_hooks outcomes (` push=ok sync=offline`), appended to the PASS status line

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base)
      BASE_REF="${2:?--base requires a branch/ref}"
      shift 2
      ;;
    --train)
      TRAIN=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --clear-red-lock)
      CLEAR_RED_LOCK=1
      shift
      ;;
    --clear-red-lock-if)
      if [[ $# -lt 2 || ! "$2" =~ ^(none|rl-[0-9a-f]{24}|[0-9a-f]{64})$ ]]; then
        echo "merge-stream: --clear-red-lock-if needs a lock id (rl-<24 hex> | 64-hex legacy digest) or 'none'" >&2
        exit 2
      fi
      CLEAR_RED_LOCK=1
      CLEAR_RED_LOCK_IF="$2"
      shift 2
      ;;
    --set-red-lock)
      SET_RED_LOCK=1
      if [[ $# -ge 2 && "${2}" != -* ]]; then
        SET_RED_REASON="$2"
        shift 2
      else
        SET_RED_REASON="main marked red"
        shift
      fi
      ;;
    --gate-cmd)
      GATE_CMD="${2:?--gate-cmd requires a command}"
      shift 2
      ;;
    --skip-ci-check)
      SKIP_CI_CHECK=1
      shift
      ;;
    --skip-kernel-review)
      SKIP_KERNEL_REVIEW=1
      shift
      ;;
    --no-warm-slot)
      WARM_SLOTS_MODE=0
      shift
      ;;
    --merge-lock)
      MERGE_LOCK_DIR="${2:?--merge-lock requires a directory or 'off'}"
      shift 2
      ;;
    --merge-lock=*)
      MERGE_LOCK_DIR="${1#--merge-lock=}"
      shift
      ;;
    --remote-gate)
      REMOTE_GATE_MODE="${2:?--remote-gate requires auto|local|<host>}"
      shift 2
      ;;
    --remote-gate=*)
      REMOTE_GATE_MODE="${1#--remote-gate=}"
      shift
      ;;
    --full)
      FORCE_FULL_GATE=1
      shift
      ;;
    --integration)
      INTEGRATION_PROMOTION=1
      shift
      ;;
    --json)
      JSON_OUT=1
      shift
      ;;
    --merge-priority)
      MERGE_PRIORITY="${2:?--merge-priority requires a lane}"
      shift 2
      ;;
    --drum)
      DRUM_ID="${2:?--drum requires a drum id}"
      shift 2
      ;;
    --push)
      AUTO_PUSH=1
      shift
      ;;
    --check-push)
      CHECK_PUSH=1
      shift
      ;;
    --sync-warm-farm)
      AUTO_SYNC_FARM=1
      shift
      ;;
    --verbose)
      VERBOSE=1
      shift
      ;;
    -h|--help)
      sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d'
      exit 0
      ;;
    -*)
      echo "merge-stream: unknown option: $1" >&2
      exit 2
      ;;
    *)
      TRAIN_REFS+=("$1")
      shift
      ;;
  esac
done

if (( TRAIN == 0 )); then
  if (( ${#TRAIN_REFS[@]} > 1 )); then
    echo "merge-stream: unexpected extra positional argument: ${TRAIN_REFS[1]} (use --train for several branches)" >&2
    exit 2
  fi
  STREAM_REF="${TRAIN_REFS[0]:-}"
  TRAIN_REFS=()
elif (( ${#TRAIN_REFS[@]} == 0 )); then
  echo "merge-stream: --train requires at least one <branch> argument" >&2
  exit 2
else
  # De-duplicate while preserving order (a branch listed twice is merged once).
  _dedup=()
  for _r in "${TRAIN_REFS[@]}"; do
    _seen=0
    for _d in "${_dedup[@]}"; do [[ "$_d" == "$_r" ]] && { _seen=1; break; }; done
    (( _seen == 1 )) || _dedup+=("$_r")
  done
  TRAIN_REFS=("${_dedup[@]}")
  unset _dedup _r _d _seen
fi

if [[ -n "$REMOTE_GATE_MODE" ]]; then
  if [[ "$REMOTE_GATE_MODE" != "auto" && "$REMOTE_GATE_MODE" != "local" && ! "$REMOTE_GATE_MODE" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$ ]]; then
    echo "merge-stream: invalid --remote-gate value: '${REMOTE_GATE_MODE}' (expected auto|local|<host>)" >&2
    exit 2
  fi
fi

REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || {
  echo "merge-stream: FAIL — not inside a git repository" >&2
  exit 2
}

if [[ -z "$REMOTE_GATE_MODE" ]]; then
  if [[ "${KOVO_POOL_OFF:-}" == "1" || "$GATE_CMD" != "$DEFAULT_GATE_CMD" ]]; then
    REMOTE_GATE_MODE="local"
  else
    REMOTE_GATE_MODE="auto"
  fi
elif [[ "$REMOTE_GATE_MODE" == "auto" && "${KOVO_POOL_OFF:-}" == "1" ]]; then
  # Explicit `auto` (merge-queue-daemon / merge-batch callers) resolves to local at once — zero pool picks,
  # SSH probes, or bounded placement wait — under KOVO_POOL_OFF=1.
  echo "merge-stream: --remote-gate auto -> local (KOVO_POOL_OFF=1)" >&2
  REMOTE_GATE_MODE="local"
fi

# Merge-train state (main-red.lock, merge-logs): the `gate` location of the one resolver
# (scripts/lib/kovo-state-dir.mts) every merge-train writer and reader uses.
STATE_DIR="$(node "${SCRIPT_DIR}/lib/kovo-state-dir.mts" gate)" || { echo "merge-stream: state dir unresolved" >&2; exit 2; }
LOCK_FILE="${STATE_DIR}/main-red.lock"
# Every main-red.lock write / delete goes through the one ownership primitive (stable lockId, compare-and-clear).
red_lock_cli() { node "${SCRIPT_DIR}/lib/main-red-lock-ownership.mts" "$@"; }

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  printf '%s' "$s"
}

json_str_array() {
  local out="" item
  for item in "$@"; do
    out+="${out:+,}\"$(json_escape "$item")\""
  done
  printf '[%s]' "$out"
}

# Final-result file descriptors: the real stdout/stderr even after quiet mode redirects fd 1/2 to
# MERGE_LOG (setup_quiet_log). Progress output keeps using fd 1/2 and therefore lands in the log.
OUT_FD=1
ERR_FD=2
MERGE_LOG=""

setup_quiet_log() {
  local label="$1" log_dir
  (( VERBOSE == 0 )) || return 0
  log_dir="${KOVO_MERGE_LOG_DIR:-${KOVO_STATE_DIR:-${STATE_DIR}}/merge-logs}"
  mkdir -p "$log_dir" 2>/dev/null || return 0
  find "$log_dir" -maxdepth 1 -name '*.log' -type f -mtime +14 -delete 2>/dev/null || true
  label="$(printf '%s' "$label" | tr -c 'A-Za-z0-9._-' '_' | cut -c1-80)"
  # A BASE_MOVED re-exec keeps the PID: suffix its log so the first attempt's log is never truncated.
  MERGE_LOG="${log_dir%/}/${label:-merge}-$(date -u +%Y%m%dT%H%M%SZ)-$$${RETRY_T0:+-retry}.log"
  : >"$MERGE_LOG" 2>/dev/null || { MERGE_LOG=""; return 0; }
  chmod 600 "$MERGE_LOG" 2>/dev/null || true
  exec {OUT_FD}>&1 {ERR_FD}>&2
  exec >>"$MERGE_LOG" 2>&1
}

# failure_digest: first failing test file + last <= 15 non-empty log lines (quiet mode only).
failure_digest() {
  [[ -n "$MERGE_LOG" && -s "$MERGE_LOG" ]] || return 0
  local first
  first="$(grep -E 'not ok|✖|FAIL|failed' "$MERGE_LOG" 2>/dev/null | grep -oE 'tests/[A-Za-z0-9_./-]+\.test\.(ts|mjs|js)' | head -1 || true)"
  [[ -n "$first" ]] && printf '  first-failing-test: %s\n' "$first"
  grep -v -E '^[[:space:]]*$' "$MERGE_LOG" 2>/dev/null | tail -n 15 | cut -c1-240 | sed 's/^/  | /' || true
}

log_suffix() {
  [[ -n "$MERGE_LOG" ]] && printf ', log=%s' "$MERGE_LOG"
  return 0
}

# log_status_line <line>: also append the final `merge-stream: <STATUS> (... elapsed=Ns)` line to
# MERGE_LOG so telemetry collectors reading merge-logs/*.log see the exact status + elapsed time.
# Called AFTER failure_digest so the digest tail never echoes the status line back.
log_status_line() {
  [[ -n "$MERGE_LOG" ]] || return 0
  printf '%s\n' "$1" >>"$MERGE_LOG" 2>/dev/null || true
}

join_csv() {
  local IFS=','
  printf '%s' "$*"
}

# Progress lines: stdout in human mode (backwards compatible), stderr in --json mode.
say() {
  if (( JSON_OUT == 1 || TRAIN == 1 )); then printf '%s\n' "$*" >&2; else printf '%s\n' "$*"; fi
}

# note_gate_verdict <branch> <sha> <status>: this one branch was judged here, outside the merge train
# (lib/branch-failure-record.mts, which keeps only a gate's failure).
note_gate_verdict() {
  node "${SCRIPT_DIR}/lib/branch-failure-record.mts" "$@" >&2 ||
    echo "merge-stream: warning: the verdict '$3' on '$1' was not recorded" >&2
}

emit_result() {
  local status="$1"
  [[ "$status" != GATE_* ]] || note_gate_verdict "$STREAM_REF" "$STREAM_SHA" "$status"
  local ok="$2"
  local reason="$3"
  local old_sha="$4"
  local new_sha="$5"
  local elapsed="$6"
  local lock_cleared="$7"
  local status_line
  if [[ "$ok" == "true" ]]; then
    status_line="$(printf 'merge-stream: %s (base=%s %s..%s, stream=%s, elapsed=%ss%s%s%s)' \
      "$status" "$BASE_REF" "${old_sha:0:8}" "${new_sha:0:8}" "${STREAM_REF:-$BASE_REF}" "$elapsed" \
      "$([[ "$lock_cleared" == "true" ]] && echo ', red-lock=cleared' || echo '')" "${HOOK_NOTES// /, }" "$(log_suffix)")"
  else
    status_line="$(printf 'merge-stream: %s — %s (base=%s %s, stream=%s, elapsed=%ss%s)' \
      "$status" "$reason" "$BASE_REF" "${old_sha:0:8}" "${STREAM_REF:-$BASE_REF}" "$elapsed" "$(log_suffix)")"
  fi
  if (( JSON_OUT == 1 )); then
    printf '{"ok":%s,"status":"%s","base":"%s","stream":"%s","oldSha":"%s","newSha":"%s","dryRun":%s,"redLockFile":"%s","redLockCleared":%s,"elapsedSeconds":%s,"reason":"%s","log":"%s"}\n' \
      "$ok" \
      "$(json_escape "$status")" \
      "$(json_escape "$BASE_REF")" \
      "$(json_escape "$STREAM_REF")" \
      "$(json_escape "$old_sha")" \
      "$(json_escape "$new_sha")" \
      "$([[ $DRY_RUN -eq 1 ]] && echo true || echo false)" \
      "$(json_escape "$LOCK_FILE")" \
      "$lock_cleared" \
      "$elapsed" \
      "$(json_escape "$reason")" \
      "$(json_escape "$MERGE_LOG")" >&"$OUT_FD"
    if [[ "$ok" != "true" && -n "$MERGE_LOG" ]]; then failure_digest >&"$ERR_FD"; fi
  elif [[ "$ok" == "true" ]]; then
    printf '%s\n' "$status_line" >&"$OUT_FD"
  else
    {
      printf '%s\n' "$status_line"
      failure_digest
    } >&"$ERR_FD"
  fi
  log_status_line "$status_line"
}

t0="$(date +%s)"
[[ "$RETRY_T0" =~ ^[0-9]+$ ]] && t0="$RETRY_T0"

if (( SET_RED_LOCK == 1 )); then
  mkdir -p "$STATE_DIR"
  base_sha_now="$(git -C "$REPO_ROOT" rev-parse --verify "${BASE_REF}^{commit}" 2>/dev/null || echo unknown)"
  printf 'locked_at=%s\nbase=%s\nsha=%s\nreason=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$BASE_REF" "$base_sha_now" "$SET_RED_REASON" \
    | red_lock_cli hold --file "$LOCK_FILE" >/dev/null
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "LOCKED_RED" "true" "$SET_RED_REASON" "$base_sha_now" "$base_sha_now" "$elapsed" "false"
  exit 0
fi

if (( TRAIN == 0 )) && [[ -z "$STREAM_REF" && "$CLEAR_RED_LOCK" -eq 0 ]]; then
  echo "merge-stream: missing <branch-or-commit> argument (use --help for usage)" >&2
  exit 2
fi

# ONE coalescing merge path: a plain `<branch>` landing on main ([--push] [--sync-warm-farm] [--json]
# [--remote-gate auto|local]) enqueues onto the merge train and waits for its batch verdict. Direct: the train
# consumer (KOVO_MERGE_STREAM_DIRECT=1), red-main recovery, --train/--dry-run/non-main, and gate knobs.
if [[ "${KOVO_MERGE_STREAM_DIRECT:-0}" != "1" && "$BASE_REF" == "main" && "$GATE_CMD" == "$DEFAULT_GATE_CMD" ]] &&
  (( TRAIN + CLEAR_RED_LOCK + DRY_RUN + INTEGRATION_PROMOTION == 0 )) && [[ "$REMOTE_GATE_MODE" =~ ^(auto|local)$ ]] &&
  [[ "$SKIP_KERNEL_REVIEW" != "1" && "$SKIP_CI_CHECK" != "1" && "$FORCE_FULL_GATE" != "1" ]]; then
  land_args=("$STREAM_REF" --remote-gate "$REMOTE_GATE_MODE")
  if (( AUTO_PUSH == 1 )); then land_args+=(--push); fi
  if (( AUTO_SYNC_FARM == 1 )); then land_args+=(--sync-warm-farm); fi
  if (( JSON_OUT == 1 )); then land_args+=(--json); fi
  if [[ -n "$MERGE_PRIORITY" ]]; then land_args+=(--merge-priority "$MERGE_PRIORITY"); fi
  if [[ -n "$DRUM_ID" ]]; then land_args+=(--drum "$DRUM_ID"); fi
  cd "$REPO_ROOT" && exec node "${SCRIPT_DIR}/lib/merge-train-land.mts" "${land_args[@]}"
fi
if [[ -n "$MERGE_PRIORITY" || -n "$DRUM_ID" ]]; then
  echo "merge-stream: --merge-priority/--drum only apply to the merge-train landing of <branch> onto main" >&2
  exit 2
fi

read_base_sha() {
  git -C "$REPO_ROOT" rev-parse --verify "refs/heads/${BASE_REF}^{commit}" 2>/dev/null ||
    git -C "$REPO_ROOT" rev-parse --verify "${BASE_REF}^{commit}" 2>/dev/null
}
BASE_SHA="$(read_base_sha || true)"
if [[ -z "$BASE_SHA" ]]; then
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "FAIL" "false" "base ref '${BASE_REF}' not found" "" "" "$elapsed" "false"
  exit 2
fi

# read_stream_head: STREAM_SHA is the commit STREAM_REF names now.
read_stream_head() {
  STREAM_SHA="$(git -C "$REPO_ROOT" rev-parse --verify "${STREAM_REF}^{commit}" 2>/dev/null || true)"
  if [[ -z "$STREAM_SHA" ]]; then
    elapsed=$(( $(date +%s) - t0 ))
    emit_result "FAIL" "false" "stream ref '${STREAM_REF}' not found" "$BASE_SHA" "" "$elapsed" "false"
    exit 2
  fi
}

if [[ -n "$STREAM_REF" ]]; then
  read_stream_head
else
  STREAM_SHA="$BASE_SHA"
fi

# Quiet mode: from here on progress/gate output goes to MERGE_LOG; final results use OUT_FD/ERR_FD.
if (( TRAIN == 1 )); then
  setup_quiet_log "train-${#TRAIN_REFS[@]}-${TRAIN_REFS[0]}"
else
  setup_quiet_log "${STREAM_REF:-${BASE_REF}-clear-red-lock}"
fi

# 0. Query GitHub Actions verify.yml status on BASE_REF: a warning line only. GitHub red never locks main and never
#    blocks a landing (only our own gates lock main); ci-auto-heal owns the heal and ledgers the red as ci_red_no_lock.
#    Stale-SHA guard: judge the current HEAD's newest non-cancelled run when one exists, else the newest overall, and
#    stay quiet on a failed run whose headSha is a strict ancestor of BASE_SHA (a newer commit supersedes it).
if [[ "$CLEAR_RED_LOCK" -eq 0 && "$SKIP_CI_CHECK" != "1" ]]; then
  if command -v "$GH_BIN" >/dev/null 2>&1 || [[ -x "$GH_BIN" ]]; then
    set +e
    ci_raw="$("$GH_BIN" run list --workflow verify.yml --branch "$BASE_REF" --event push --limit 10 --json conclusion,status,databaseId,headSha,createdAt 2>/dev/null)"
    ci_rc=$?
    set -e
    if (( ci_rc == 0 )) && [[ -n "$ci_raw" ]]; then
      ci_parsed="$(node -e '
        try {
          const runs = JSON.parse(process.argv[1]);
          if (Array.isArray(runs)) {
            const live = runs.filter((r) => r && r.conclusion !== "cancelled" && r.conclusion !== "skipped");
            live.sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || "")));
            const r = live.find((x) => x.headSha && x.headSha === process.argv[2]) || live[0];
            if (r) console.log(`${r.status === "completed" ? r.conclusion || "" : ""}|${r.databaseId || ""}|${r.headSha || ""}`);
          }
        } catch {}
      ' "$ci_raw" "$BASE_SHA" 2>/dev/null || true)"
      IFS='|' read -r ci_conclusion ci_run_id ci_head_sha <<< "$ci_parsed"
      if [[ "${ci_conclusion:-}" == "failure" ]] && ! { [[ -n "$ci_head_sha" && "$ci_head_sha" != "$BASE_SHA" ]] \
          && git -C "$REPO_ROOT" merge-base --is-ancestor "$ci_head_sha" "$BASE_SHA" 2>/dev/null; }; then
        ci_msg="merge-stream: warning — CI verify.yml run #${ci_run_id:-unknown} concluded failure on ${BASE_REF} (GitHub-only red: main not locked; ci-auto-heal owns the fix)"
        echo "$ci_msg" >&2
        if [[ "$ERR_FD" != "2" ]]; then echo "$ci_msg" >&"$ERR_FD"; fi
      fi
    else
      echo "merge-stream: notice — skipping CI check (gh unavailable/offline or no GitHub remote for '${BASE_REF}')" >&2
    fi
  else
    echo "merge-stream: notice — skipping CI check ('${GH_BIN}' not found)" >&2
  fi
fi

# red_lock_identity: "<inode>:<sha256>" of main-red.lock, or empty when absent / unreadable.
red_lock_identity() {
  [[ -f "$LOCK_FILE" ]] || return 0
  local ino sum
  ino="$(stat -c %i "$LOCK_FILE" 2>/dev/null || stat -f %i "$LOCK_FILE" 2>/dev/null || true)"
  sum="$( { sha256sum "$LOCK_FILE" 2>/dev/null || shasum -a 256 "$LOCK_FILE" 2>/dev/null || true; } | awk '{print $1}')"
  if [[ -n "$ino" && -n "$sum" ]]; then printf '%s:%s' "$ino" "$sum"; fi
}
# BH20-02 parity with merge-batch.mjs isWaivedRedLock: --clear-red-lock waives ONLY the exact lock
# (inode + content) observed at preflight. A lock created or rewritten later (merge_batch_main_red,
# --set-red-lock while the gate ran) is never waived and never removed.
# --clear-red-lock-if pins the waiver to one lockId (one read: `identity` prints "<token> <inode>:<sha256>"); a lock
# with another id (replaced since the caller read it) is not waived and blocks this run.
WAIVED_RED_LOCK=""
if [[ -n "$CLEAR_RED_LOCK_IF" ]]; then
  pinned_ident="$(red_lock_cli identity --file "$LOCK_FILE" || true)"
  if [[ "$CLEAR_RED_LOCK_IF" != "none" && "${pinned_ident%% *}" == "$CLEAR_RED_LOCK_IF" ]]; then
    WAIVED_RED_LOCK="${pinned_ident#* }"
  elif [[ -n "$pinned_ident" ]]; then
    echo "merge-stream: notice — main-red.lock ${pinned_ident%% *} is not the pinned lock ${CLEAR_RED_LOCK_IF}; not waived" >&2
  fi
elif (( CLEAR_RED_LOCK == 1 )); then WAIVED_RED_LOCK="$(red_lock_identity)"; fi
# The PASS that clears a red lock must prove the base green: the diff's own selection may never reach the red tests.
[[ -z "$WAIVED_RED_LOCK" ]] || FORCE_FULL_GATE=1
red_lock_waived() { [[ -n "$WAIVED_RED_LOCK" && "$(red_lock_identity)" == "$WAIVED_RED_LOCK" ]]; }
# red_lock_clear_waived: compare-and-clear of exactly the waived lock (atomic, via the ownership primitive).
red_lock_clear_waived() {
  [[ -n "$WAIVED_RED_LOCK" ]] && red_lock_cli clear --file "$LOCK_FILE" --exact "$WAIVED_RED_LOCK" >/dev/null 2>&1
}
# red_lock_present: main-red.lock blocks this run unless it is the exact lock waived at preflight.
red_lock_present() { [[ -f "$LOCK_FILE" ]] && ! red_lock_waived; }
red_lock_summary() { tr '\n' '; ' <"$LOCK_FILE" 2>/dev/null | sed 's/; $//'; }

# red_lock_auto_clear: a CI-sourced main-red.lock (source=ci_check|ci_auto_heal) is stale once verify.yml
# concluded success on a newer descendant of the locked sha (origin/<base>, BASE_SHA) or, when those have no
# completed run, on the locked sha itself (re-run). The newest completed run of the first candidate decides.
# Fail-safe: SKIP_CI_CHECK, gh missing/erroring, unparsable output, a manual lock, a lock rewritten while gh
# was queried, or any non-success verdict keeps the lock (BLOCKED_RED_MAIN below).
red_lock_auto_clear() {
  [[ "$SKIP_CI_CHECK" != "1" ]] && red_lock_present || return 1
  local ident src locked c cands="" origin_sha ci_runs verdict run_id run_sha msg
  ident="$(red_lock_identity)"
  src="$(sed -n 's/^source=//p' "$LOCK_FILE" 2>/dev/null | head -n 1)"
  [[ "$src" == "ci_check" || "$src" == "ci_auto_heal" ]] || return 1
  locked="$(sed -n 's/^sha=//p' "$LOCK_FILE" 2>/dev/null | head -n 1)"
  [[ "$locked" =~ ^[0-9a-f]{7,64}$ ]] || return 1
  { command -v "$GH_BIN" >/dev/null 2>&1 || [[ -x "$GH_BIN" ]]; } || return 1
  ci_runs="$("$GH_BIN" run list --workflow verify.yml --branch "$BASE_REF" --limit 5 --json headSha,conclusion,databaseId 2>/dev/null)" \
    || return 1
  origin_sha="$(git -C "$REPO_ROOT" rev-parse --verify -q "refs/remotes/origin/${BASE_REF}^{commit}" 2>/dev/null || true)"
  for c in "$origin_sha" "$BASE_SHA"; do
    if [[ -n "$c" && "$c" != "$locked"* ]] && git -C "$REPO_ROOT" merge-base --is-ancestor "$locked" "$c" 2>/dev/null; then
      cands+="${cands:+,}${c}"
    fi
  done
  cands+="${cands:+,}${locked}"
  verdict="$(node -e '
    const runs = JSON.parse(process.argv[1]);
    if (!Array.isArray(runs)) process.exit(1);
    const done = runs.filter((r) => r && typeof r.headSha === "string" && r.conclusion
      && r.conclusion !== "cancelled" && r.conclusion !== "skipped");
    for (const c of process.argv[2].split(",")) {
      const r = done.find((x) => x.headSha.startsWith(c));
      if (!r) continue;
      if (r.conclusion !== "success" || !/^[0-9]+$/.test(String(r.databaseId))) process.exit(1);
      console.log(`${r.databaseId}|${r.headSha}`);
      process.exit(0);
    }
    process.exit(1);
  ' "$ci_runs" "$cands" 2>/dev/null)" || return 1
  IFS='|' read -r run_id run_sha <<<"$verdict"
  [[ "$run_id" =~ ^[0-9]+$ && -n "$run_sha" ]] || return 1
  red_lock_cli clear --file "$LOCK_FILE" --exact "$ident" >/dev/null 2>&1 || return 1
  msg="merge-stream: AUTO_CLEARED_RED_LOCK — CI verify.yml run #${run_id} succeeded on ${run_sha}"
  echo "$msg" >&2
  if [[ "$ERR_FD" != "2" ]]; then echo "$msg" >&"$ERR_FD"; fi
}

# 1. External red-main lock check (blocks ALL merges until resolved and re-verified with --clear-red-lock).
#    A CI-sourced lock refuted by a green verify.yml run is auto-cleared first (red_lock_auto_clear).
red_lock_auto_clear || true
if red_lock_present; then
  lock_summary="$(red_lock_summary)"
  elapsed=$(( $(date +%s) - t0 ))
  if (( TRAIN == 1 )); then
    STREAM_REF="$(join_csv "${TRAIN_REFS[@]}")"
  fi
  emit_result "BLOCKED_RED_MAIN" "false" "main is locked red (${LOCK_FILE}: ${lock_summary}); fix base and re-run with --clear-red-lock" "$BASE_SHA" "$BASE_SHA" "$elapsed" "false"
  exit 1
fi

# 2. Protect /tmp tmpfs by defaulting TMPDIR to a per-run subdir under
#    ${KOVO_TMPDIR:-$HOME/guardian-bench-tmp} when TMPDIR is unset/empty,
#    bridged via a short /tmp/kt-XXXX symlink whenever the real path exceeds 24 bytes
#    so Linux AF_UNIX sun_path (108-byte cap) stays short while bytes live on disk.
RUN_TMPDIR=""
RUN_TMPDIR_LINK=""
WORKTREE_DIR=""
WORKTREE_IS_SLOT=0
SLOT_FD=""
EPHEMERAL_WORKTREES=()
cleanup() {
  local wt
  for wt in "${EPHEMERAL_WORKTREES[@]}"; do
    if [[ -n "$wt" && -e "$wt" ]]; then
      git -C "$REPO_ROOT" worktree remove --force "$wt" >/dev/null 2>&1 || true
      rm -rf "$wt" >/dev/null 2>&1 || true
    fi
  done
  if (( ${#EPHEMERAL_WORKTREES[@]} > 0 )); then
    git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true
  fi
  if (( WORKTREE_IS_SLOT == 1 )) && [[ -n "${WORKTREE_DIR:-}" && -e "$WORKTREE_DIR" ]]; then
    # Warm slot: keep the worktree (and its .kovo/ caches); only drop an in-progress merge.
    git -C "$WORKTREE_DIR" merge --abort >/dev/null 2>&1 || true
  fi
  if [[ -n "${RUN_TMPDIR_LINK:-}" && ( -L "$RUN_TMPDIR_LINK" || -e "$RUN_TMPDIR_LINK" ) ]]; then
    rm -f "$RUN_TMPDIR_LINK" >/dev/null 2>&1 || true
  fi
  gate_log_drop
  if [[ -n "${RUN_TMPDIR:-}" && -e "$RUN_TMPDIR" ]]; then
    rm -rf "$RUN_TMPDIR" >/dev/null 2>&1 || true
  fi
}
trap 'early_layer1_abort; release_merge_lock; release_merge_gate_lease; cleanup' EXIT

if [[ -z "${TMPDIR:-}" ]]; then
  _kovo_tmp_base="${KOVO_TMPDIR:-${HOME:+${HOME}/guardian-bench-tmp}}"
  if [[ -n "$_kovo_tmp_base" && -d "$_kovo_tmp_base" && -w "$_kovo_tmp_base" ]]; then
    if _kovo_tmp_abs="$(cd "$_kovo_tmp_base" 2>/dev/null && pwd)"; then
      RUN_TMPDIR="$(mktemp -d "${_kovo_tmp_abs%/}/kg-XXXXXX")"
      if (( ${#RUN_TMPDIR} > 24 )) && [[ -d /tmp && -w /tmp ]]; then
        _kovo_link_attempt=0
        while (( _kovo_link_attempt < 16 )); do
          _kovo_cand="$(mktemp -u /tmp/kt-XXXX)"
          if ln -s "$RUN_TMPDIR" "$_kovo_cand" 2>/dev/null; then
            RUN_TMPDIR_LINK="$_kovo_cand"
            break
          fi
          _kovo_link_attempt=$(( _kovo_link_attempt + 1 ))
        done
        unset _kovo_link_attempt _kovo_cand
      fi
      if [[ -n "$RUN_TMPDIR_LINK" ]]; then
        export TMPDIR="$RUN_TMPDIR_LINK"
      else
        export TMPDIR="$RUN_TMPDIR"
      fi
    fi
    unset _kovo_tmp_abs
  fi
  unset _kovo_tmp_base
fi

# ---------------------------------------------------------------------------------------------
# Worktree helpers (warm slots + mktemp fallback)
# ---------------------------------------------------------------------------------------------

# Reuse node_modules when present in the repo checkout (gitignored; avoids slow npm ci) via the shared
# scripts/lib/link-worktree-deps.mts (realpath links + info/exclude entries; a failed link fails the caller).
link_node_modules() {
  node "${SCRIPT_DIR}/lib/link-worktree-deps.mts" --source "$REPO_ROOT" --wt "$1" >/dev/null
}

REPO_COMMON_DIR="$(git -C "$REPO_ROOT" rev-parse --path-format=absolute --git-common-dir 2>/dev/null || true)"
REPO_COMMON_DIR="$(readlink -f "$REPO_COMMON_DIR" 2>/dev/null || echo "$REPO_COMMON_DIR")"
MERGE_GATE_LEASE_FILE="${RUN_TMPDIR:-${TMPDIR:-$REPO_COMMON_DIR}}/kovo-merge-gate-lease.$$"

warm_slots_enabled() {
  case "$WARM_SLOTS_MODE" in
    1|on|true|yes) ;;
    0|off|false|no) return 1 ;;
    *)
      # auto: only for the real gate (custom --gate-cmd callers keep throw-away worktrees).
      [[ "$GATE_CMD" == "$DEFAULT_GATE_CMD" && -e "${REPO_ROOT}/node_modules" ]] || return 1
      ;;
  esac
  command -v flock >/dev/null 2>&1 || return 1
  [[ -n "$REPO_COMMON_DIR" ]] || return 1
  return 0
}

# Is <dir> a worktree of THIS repository?
slot_belongs_to_repo() {
  local dir="$1" common
  [[ -e "$dir/.git" ]] || return 1
  common="$(git -C "$dir" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || return 1
  common="$(readlink -f "$common" 2>/dev/null || echo "$common")"
  [[ "$common" == "$REPO_COMMON_DIR" ]]
}

# Status must be empty after reset (`.kovo/` caches are tolerated when a repo does not ignore them).
slot_is_clean() {
  local dir="$1" porcelain
  porcelain="$(git -C "$dir" status --porcelain 2>/dev/null)" || return 1
  porcelain="$(printf '%s\n' "$porcelain" | grep -v -E '^\?\? \.kovo/$' | grep -v '^$' || true)"
  [[ -z "$porcelain" ]]
}

# Reset a worktree to <sha>: abort merges, force checkout, clean EVERYTHING except .kovo/ caches and a
# real build/ whose stamp is valid for <sha> (warm slots skip the `vite build` re-wipe), then assert a
# clean status and re-link node_modules. Works for slots and mktemp worktrees.
reset_worktree() {
  local dir="$1" sha="$2" keep=()
  git -C "$dir" merge --abort >/dev/null 2>&1 || true
  git -C "$dir" checkout --quiet --detach -f "$sha" >/dev/null 2>&1 || return 1
  [[ -d "$dir/build" && ! -L "$dir/build" ]] && build_stamp_matches "$dir/build" "$sha" && keep=(-e /build/)
  git -C "$dir" clean -ffdxq -e /.kovo/ "${keep[@]}" >/dev/null 2>&1 || return 1
  slot_is_clean "$dir" || return 1
  link_node_modules "$dir"
}

prune_stale_slot_namespaces() {
  local root="$1" ns recorded
  [[ -d "$root" ]] || return 0
  for ns in "$root"/*/; do
    ns="${ns%/}"
    [[ -f "$ns/.repo" ]] || continue
    recorded="$(head -1 "$ns/.repo" 2>/dev/null || true)"
    if [[ -n "$recorded" && ! -d "$recorded" ]]; then
      rm -rf "$ns" >/dev/null 2>&1 || true
    fi
  done
}

# acquire_warm_slot <sha>: sets WORKTREE_DIR + WORKTREE_IS_SLOT=1 and holds an exclusive flock on
# the slot lockfile for the life of this process. Returns 1 when every slot is busy/unusable.
acquire_warm_slot() {
  local sha="$1"
  local root="${KOVO_MERGE_SLOTS_DIR:-${XDG_CACHE_HOME:-${HOME}/.cache}/kovo/merge-slots}"
  local count="${KOVO_MERGE_SLOT_COUNT:-2}"
  [[ "$count" =~ ^[1-9][0-9]*$ ]] || count=2
  local key name ns i dir fd
  key="$(printf '%s' "$REPO_COMMON_DIR" | sha256sum 2>/dev/null | cut -c1-12)"
  [[ -n "$key" ]] || return 1
  name="$(basename "$(dirname "$REPO_COMMON_DIR")" | tr -c 'A-Za-z0-9._\n-' '_')"
  ns="${root%/}/${name}-${key}"
  mkdir -p "$ns" 2>/dev/null || return 1
  prune_stale_slot_namespaces "${root%/}"
  mkdir -p "$ns" 2>/dev/null || return 1
  printf '%s\n' "$REPO_COMMON_DIR" >"$ns/.repo" 2>/dev/null || return 1

  for (( i = 1; i <= count; i++ )); do
    dir="$ns/slot-$i"
    exec {fd}>"$ns/slot-$i.lock" || continue
    if ! flock -n "$fd"; then
      exec {fd}>&-
      continue
    fi
    if [[ -e "$dir" ]] && slot_belongs_to_repo "$dir" && reset_worktree "$dir" "$sha"; then
      SLOT_FD="$fd"; WORKTREE_DIR="$dir"; WORKTREE_IS_SLOT=1
      say "== merge-stream: reusing warm merge slot ${dir}"
      return 0
    fi
    # Missing, foreign, or unrecoverably dirty: recreate from scratch.
    if [[ -e "$dir" ]]; then
      git -C "$REPO_ROOT" worktree remove --force "$dir" >/dev/null 2>&1 || true
      rm -rf "$dir" >/dev/null 2>&1 || true
    fi
    git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true
    if git -C "$REPO_ROOT" worktree add --quiet --detach "$dir" "$sha" >/dev/null 2>&1 \
      && reset_worktree "$dir" "$sha"; then
      SLOT_FD="$fd"; WORKTREE_DIR="$dir"; WORKTREE_IS_SLOT=1
      say "== merge-stream: created warm merge slot ${dir}"
      return 0
    fi
    exec {fd}>&-
  done
  return 1
}

acquire_worktree() {
  local sha="$1"
  if warm_slots_enabled && acquire_warm_slot "$sha"; then
    return 0
  fi
  WORKTREE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-merge-stream-XXXXXX")"
  WORKTREE_IS_SLOT=0
  EPHEMERAL_WORKTREES+=("$WORKTREE_DIR")
  git -C "$REPO_ROOT" worktree add --quiet --detach "$WORKTREE_DIR" "$sha"
  link_node_modules "$WORKTREE_DIR"
}

# ---------------------------------------------------------------------------------------------
# Gate / review / stamp / fast-forward primitives (shared by single-branch and --train)
# ---------------------------------------------------------------------------------------------

# gate_scope_fast_test_mode <base_sha>: classify the merged tree's gate scope BEFORE any build by
# asking worker-gate.sh for its own fail-closed plan (`--print-plan`), so build decisions and the
# gate can never disagree. Prints the plan's fastTestMode (`full` | `scoped` | `skip`); prints
# `full` whenever the plan cannot be resolved (custom --gate-cmd, missing script, parse error).
gate_scope_fast_test_mode() {
  local base_sha="$1" plan_json=""
  if [[ "$GATE_CMD" != "$DEFAULT_GATE_CMD" || ! -f "${WORKTREE_DIR}/scripts/worker-gate.sh" ]]; then
    echo full
    return 0
  fi
  plan_json="$(
    cd "$WORKTREE_DIR" && \
      KOVO_GATE_BASE_REF="$base_sha" KOVO_CONTRACT_BASE="$base_sha" \
      KOVO_GATE_FULL="$([[ "$FORCE_FULL_GATE" == "1" ]] && echo 1 || echo 0)" \
      bash scripts/worker-gate.sh --print-plan 2>/dev/null
  )" || plan_json=""
  PLAN_JSON="$plan_json" node -e '
    try {
      const p = JSON.parse(process.env.PLAN_JSON || "")
      const m = p && p.fastTestMode
      process.stdout.write(m === "skip" || m === "scoped" || m === "full" ? m : "full")
    } catch { process.stdout.write("full") }
  ' 2>/dev/null || echo full
}

# Build inputs (client + SSR bundle, incl. src/server/** and src/actions*.ts): a diff touching one must rebuild
# build/. ONE source of truth, scripts/lib/build-inputs.mts (its CLI prints the ERE), loaded lazily once.
BUILD_INPUT_RE=""
# diff_touches_build_input <git-dir> <range>: <range> changes a build input. Fails closed (returns 0 = touched)
# when the diff fails or build-inputs.mts is unreadable (then every path counts as a build input).
diff_touches_build_input() {
  local repo="$1" range="$2" names=""
  if [[ -z "$BUILD_INPUT_RE" ]]; then
    BUILD_INPUT_RE="$(node "${SCRIPT_DIR}/lib/build-inputs.mts" --ere 2>/dev/null)" || BUILD_INPUT_RE=""
    if [[ -z "$BUILD_INPUT_RE" ]]; then
      echo "merge-stream: cannot read ${SCRIPT_DIR}/lib/build-inputs.mts; every change counts as a build input" >&2
      BUILD_INPUT_RE='.'
    fi
  fi
  names="$(git -C "$repo" diff --name-only "$range" 2>/dev/null)" || return 0
  grep -Eq "$BUILD_INPUT_RE" <<<"$names"
}

# prepare_build <base_sha> <merged_sha>: build/ before worker-gate.sh so parallel Playwright suites
# never race on `npm run build`. Runs AFTER scope classification:
#   - rebuild only when the merged diff touches a build input (diff_touches_build_input);
#   - otherwise symlink REPO_ROOT/build when it exists;
#   - when REPO_ROOT/build is missing, build only if the gate will actually run suites
#     (fastTestMode full/scoped) — narrow non-code diffs (fastTestMode=skip) NEVER run `vite build`.
# REPO_ROOT/build is reused only when its build/.kovo-build-sha stamp matches base_sha (equal, or an
# ancestor with no build inputs changed since); an unstamped/stale root build is never linked.
# A fresh worktree build is stamped with merged_sha. Returns the build exit code.
# A preserved slot build/ (reset_worktree) is kept only while its stamp stays valid for merged_sha.
# <defer>=1 (the default local worker-gate is build/'s only consumer): a needed build is NOT run here; worker-gate
# builds it in the background (build-consumer suites wait for it) and stamp_gate_build stamps it after PASS.
BUILD_STAMP_NAME=".kovo-build-sha"

# build_stamp_matches <build_dir> <sha>: the bundle in <build_dir> is valid for <sha>.
build_stamp_matches() {
  local dir="$1" sha="$2" stamp=""
  stamp="$(head -n1 -- "${dir}/${BUILD_STAMP_NAME}" 2>/dev/null | tr -d '[:space:]' || true)"
  [[ "$stamp" =~ ^[0-9a-f]{40}$ ]] || return 1
  [[ "$stamp" == "$sha" ]] && return 0
  git -C "$REPO_ROOT" merge-base --is-ancestor "$stamp" "$sha" 2>/dev/null || return 1
  ! diff_touches_build_input "$REPO_ROOT" "${stamp}..${sha}"
}

prepare_build() {
  local base_sha="$1" merged_sha="$2" defer="${3:-0}" need_build=0 build_rc=0 build_target fast_mode="full" have_root_build=0
  [[ "$GATE_CMD" == "$DEFAULT_GATE_CMD" ]] || defer=0 # a custom gate command owns no background prebuild
  if [[ -d "${WORKTREE_DIR}/build" && ! -L "${WORKTREE_DIR}/build" ]] \
    && ! build_stamp_matches "${WORKTREE_DIR}/build" "$merged_sha"; then
    rm -rf "${WORKTREE_DIR}/build"
  fi
  # worker-gate's own build-input reuse check, decided now (before any parallel early Layer-1 leg boots build/), so
  # the gate never wipes a build/ another leg is serving.
  [[ ! -d "${WORKTREE_DIR}/build" ]] || build_reuse_check_in "$WORKTREE_DIR" >&2
  if [[ -f "${WORKTREE_DIR}/package.json" && -e "${WORKTREE_DIR}/node_modules" && ! -e "${WORKTREE_DIR}/build" ]]; then
    fast_mode="$(gate_scope_fast_test_mode "$base_sha")"
    if [[ -f "${REPO_ROOT}/build/server/server.js" && -d "${REPO_ROOT}/build/client" ]]; then
      if build_stamp_matches "${REPO_ROOT}/build" "$base_sha"; then
        have_root_build=1
      elif (( JSON_OUT == 0 )); then
        echo "== merge-stream: not reusing ${REPO_ROOT}/build (${BUILD_STAMP_NAME} missing or stale vs ${base_sha:0:8})"
      fi
    fi
    if [[ "$merged_sha" != "$base_sha" ]] \
      && diff_touches_build_input "$WORKTREE_DIR" "$base_sha..$merged_sha"; then
      need_build=1
    elif (( have_root_build == 0 )) && [[ "$fast_mode" != "skip" ]]; then
      need_build=1
    fi
    if (( need_build == 1 && defer == 1 )); then
      say "== merge-stream: deferring client/SSR build to worker-gate's background prebuild"
    elif (( need_build == 1 )); then
      set +e
      if (( JSON_OUT == 1 )); then
        (cd "$WORKTREE_DIR" && npm run build) >&2
        build_rc=$?
      else
        echo "== merge-stream: building client/SSR bundle once in merge worktree"
        (cd "$WORKTREE_DIR" && npm run build)
        build_rc=$?
      fi
      set -e
      if (( build_rc == 0 )) && [[ -d "${WORKTREE_DIR}/build" && ! -L "${WORKTREE_DIR}/build" ]]; then
        printf '%s\n' "$merged_sha" >"${WORKTREE_DIR}/build/${BUILD_STAMP_NAME}" 2>/dev/null || true
        build_reuse_stamp_in "$WORKTREE_DIR" || echo "WARN: merge-stream: build-input stamp not written; worker-gate rebuilds build/" >&2
      fi
    elif (( have_root_build == 1 )); then
      build_target="$(readlink -f "${REPO_ROOT}/build" 2>/dev/null || echo "${REPO_ROOT}/build")"
      ln -s "$build_target" "${WORKTREE_DIR}/build"
    elif (( JSON_OUT == 0 )); then
      echo "== merge-stream: skipping client/SSR build (gate scope fastTestMode=${fast_mode}; no build inputs touched)"
    fi
  fi
  return "$build_rc"
}

# stamp_gate_build <merged_sha>: after a PASSING local gate, stamp the unstamped build/ worker-gate's
# prebuild produced, so the next warm-slot reset keeps it (reset_worktree).
stamp_gate_build() {
  local b="${WORKTREE_DIR}/build"
  [[ -d "$b" && ! -L "$b" && -f "$b/server/server.js" && -d "$b/client" && ! -f "$b/${BUILD_STAMP_NAME}" ]] || return 0
  printf '%s\n' "$1" >"$b/${BUILD_STAMP_NAME}" 2>/dev/null || true
}

# resolve_local_gate_state: LOCAL_GATE_DISABLED=1 when the compute-pool registry parks `local` (post-job-remote-offload
# isLocalNodeDisabled, the one reader; an unreadable registry fails closed). Then no gate, build or fast suite runs
# here: an unplaced / unreachable remote gate is GATE_UNAVAILABLE (retried). Read once per process, before any pick.
# It reads only the registry placement reads: with no $POOL_SCHEDULER (or no node) resolve_remote_gate_host /
# run_remote_gate consult no pool at all, so no registry is in play and `local` stays enabled (today's behaviour).
# A checkout without node_modules cannot run the default gate either (its failure would blame the branch): same rule.
LOCAL_GATE_DISABLED=""
LOCAL_GATE_WHY="local node disabled"
LOCAL_GATE_FALLBACK="falling back to local gate"
resolve_local_gate_state() {
  [[ -z "$LOCAL_GATE_DISABLED" ]] || return 0
  local state="enabled"
  LOCAL_GATE_DISABLED=0
  if [[ -f "$POOL_SCHEDULER" ]] && command -v node >/dev/null 2>&1; then
    state="$(node --input-type=module -e '
      const { pathToFileURL } = await import("node:url")
      const { isLocalNodeDisabled } = await import(pathToFileURL(process.argv[1]).href)
      process.stdout.write(isLocalNodeDisabled() ? "disabled" : "enabled")' \
      "${SCRIPT_DIR}/lib/post-job-remote-offload.mts")" || true
  fi
  if [[ "$state" != "enabled" ]]; then
    LOCAL_GATE_DISABLED=1
    echo "merge-stream: local node ${state:-registry unreadable (fail closed)}; no local gate" >&2
  elif [[ "$GATE_CMD" == "$DEFAULT_GATE_CMD" && ! -e "${REPO_ROOT}/node_modules" ]]; then
    LOCAL_GATE_DISABLED=1
    LOCAL_GATE_WHY="node_modules missing"
    echo "merge-stream: no ${REPO_ROOT}/node_modules; no local gate" >&2
  fi
  (( LOCAL_GATE_DISABLED == 0 )) || LOCAL_GATE_FALLBACK="${LOCAL_GATE_WHY} (no local fallback)"
}

# resolve_remote_gate_host [exclude]: returns "local" or a remote SSH host alias for the merged-tree gate
# (a leased `pick`; `exclude` skips one node/host, used for the sibling retry after an unreachable remote gate).
resolve_remote_gate_host() {
  local exclude="${1:-}"
  if [[ "$REMOTE_GATE_MODE" == "local" ]]; then
    echo "local"
    return 0
  fi
  if [[ "$REMOTE_GATE_MODE" != "auto" ]]; then
    echo "$REMOTE_GATE_MODE"
    return 0
  fi
  if [[ ! -f "$POOL_SCHEDULER" ]] || ! command -v node >/dev/null 2>&1; then
    echo "local"
    return 0
  fi
  local pick_json="" fields="" action="" host="" lease_id="" reason="" best="" elapsed=0 t0="$SECONDS"
  # One wait across this placement's picks: the id, and the first refusal once a pick answered one.
  local wait_id="ms-$$-${RANDOM}${RANDOM}" wait_since=""
  local picker
  local -a pin=()
  [[ -n "$exclude" || "${KOVO_GATE_LOCAL_FIRST:-1}" != "1" || "$LOCAL_GATE_DISABLED" == "1" ]] ||
    pin=(--node-name local)
  local max_wait="${KOVO_MERGE_GATE_PLACE_WAIT_SEC:-120}" poll="${KOVO_MERGE_GATE_PLACE_POLL_SEC:-15}"
  [[ "$max_wait" =~ ^[0-9]+$ ]] || max_wait=120
  [[ "$poll" =~ ^[1-9][0-9]*$ ]] || poll=15
  # Callers run this inside $(...): bind the merge-gate lease to THIS script's PID ($$ is the main shell
  # even in a subshell), never pool-scheduler's default process.ppid (the transient $(...) subshell,
  # which exits on echo and lets pool-leases prune the lease before the gate even starts).
  release_merge_gate_lease
  # Bounded placement wait: transient capacity waits re-pick every $poll s up to $max_wait s (a wait
  # records no lease); a non-transient wait (no_eligible_node, unparsable output) gates locally at once.
  while :; do
    picker="$POOL_SCHEDULER"
    if (( ${#pin[@]} )) && [[ "$picker" == "${SCRIPT_DIR}/pool-scheduler.mjs" ]]; then
      picker="${SCRIPT_DIR}/lib/pool-headroom.mjs"
    fi
    local -a waiting=()
    (( ${#pin[@]} )) || waiting=(--wait-id "$wait_id" --wait-asks first ${wait_since:+--wait-since "$wait_since"})
    pick_json="$(node "$picker" pick --job merge-gate --lease-pid "$$" --json \
      "${pin[@]}" "${waiting[@]}" ${exclude:+--exclude-node "$exclude"} 2>/dev/null)" || true
    # One parse -> action, leaseId, remote host, wait reason, best=<node>:<pct> (\x1f keeps empty fields),
    # then the first refusal of a refused pick.
    fields="$(node "${SCRIPT_DIR}/lib/merge-gate-placement.mjs" pick-fields <<<"$pick_json")" || return 1
    IFS=$'\x1f' read -r action lease_id host reason best wait_since <<<"$fields" || true
    if [[ -n "$lease_id" ]] && ! printf '%s\n' "$lease_id" >"$MERGE_GATE_LEASE_FILE"; then
      node "$POOL_SCHEDULER" release --lease-id "$lease_id" >/dev/null
      return 1
    fi
    if (( ${#pin[@]} )); then
      pin=()
      if [[ "$action" != "place" || -n "$host" || -z "$lease_id" ]]; then
        release_merge_gate_lease
        continue
      fi
      echo "merge-stream: gate=local (local headroom ok)" >&2
    fi
    [[ "$action" == "place" ]] && break
    host=""
    elapsed=$(( SECONDS - t0 ))
    if [[ "$reason" =~ ^(pool_saturated|insufficient_cores|insufficient_ram)$ ]] && (( elapsed + poll <= max_wait )); then
      echo "merge-stream: gate placement wait reason=${reason:-unknown} best=${best:--:-}" \
        "(${elapsed}s/${max_wait}s); re-polling in ${poll}s" >&2
      sleep "$poll"
      continue
    fi
    echo "merge-stream: gate placement wait reason=${reason:-unknown} best=${best:--:-}" \
        "(${elapsed}s/${max_wait}s); $([[ "$LOCAL_GATE_DISABLED" == "1" ]] && echo 'no remote gate' || echo 'gate runs locally')" >&2
    break
  done
  [[ -z "$wait_since" ]] || node "${SCRIPT_DIR}/lib/merge-gate-placement.mjs" end-wait "$wait_id" "$$" || true
  echo "${host:-local}"
}

# run_remote_gate <host> <base_sha> <merged_sha> <label>: ship merged_sha via git bundle + scp and
# run worker-gate in an isolated remote worktree. Returns 0 on PASS, 75 when SSH/remote-repo is
# unreachable (caller falls back to local), or non-zero on actual gate failure (fail-closed).
run_remote_gate() {
  local host="$1" base_sha="$2" merged_sha="$3" label="${4:-}" rc=0
  if [[ ! -f "$POOL_SCHEDULER" ]] || ! command -v node >/dev/null 2>&1; then
    return 75
  fi
  local -a args=(
    "$POOL_SCHEDULER" remote-gate
    --host "$host"
    --repo "$REPO_ROOT"
    --sha "$merged_sha"
    --base-sha "$base_sha"
    --base-ref "$BASE_REF"
    --gate-cmd "$GATE_CMD"
  )
  if [[ -n "$label" && "$label" =~ ^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$ ]]; then
    args+=(--branch "$label")
  fi
  if [[ -n "$REMOTE_REPO_DIR" ]]; then
    args+=(--remote-repo "$REMOTE_REPO_DIR")
  fi
  if [[ "$FORCE_FULL_GATE" == "1" ]]; then
    args+=(--full)
  fi
  start_merge_gate_heartbeat
  set +e
  if (( JSON_OUT == 1 )); then
    gate_logged node "${args[@]}" >&2
    rc=$?
  else
    gate_logged node "${args[@]}"
    rc=$?
  fi
  set -e
  stop_merge_gate_heartbeat
  return "$rc"
}

# run_remote_gate_or_sibling <host> <base_sha> <merged_sha> <label>: run_remote_gate; on exit 75 (unreachable)
# in auto mode, ONE sibling node from a fresh leased pick excluding <host> (the dead node's lease is released
# first) before the caller's local fallback. REMOTE_GATE_HOST = the host that ran last.
run_remote_gate_or_sibling() {
  local rc=0 sibling=""
  REMOTE_GATE_HOST="$1"
  run_remote_gate "$@" || rc=$?
  (( rc == 75 )) && [[ "$REMOTE_GATE_MODE" == "auto" ]] || return "$rc"
  sibling="$(resolve_remote_gate_host "$1")"
  [[ "$sibling" != "local" && "$sibling" != "$1" ]] || return "$rc"
  echo "merge-stream: notice — remote gate on '$1' unreachable; retrying on sibling '${sibling}'" >&2
  REMOTE_GATE_HOST="$sibling"
  rc=0
  run_remote_gate "$sibling" "${@:2}" || rc=$?
  return "$rc"
}

# run_gate <base_sha>: the single authoritative gate command on the merged tree in WORKTREE_DIR.
run_gate() {
  local base_sha="$1" rc=0
  set +e
  (
    cd "$WORKTREE_DIR"
    export KOVO_CONTRACT_BASE="$base_sha"
    export KOVO_GATE_BASE_REF="$base_sha"
    export KOVO_MERGE_STREAM_BASE="$BASE_REF"
    if [[ "$FORCE_FULL_GATE" == "1" ]]; then
      export KOVO_GATE_FULL=1
    fi
    if (( JSON_OUT == 1 )); then
      gate_logged bash -c "$GATE_CMD" >&2
    else
      gate_logged bash -c "$GATE_CMD"
    fi
  )
  rc=$?
  set -e
  return "$rc"
}

# unlanded_upstream <ref> <sha>: the refusal lines when <ref> would bring main the code of an upstream that has not
# landed (trusted lib/unlanded-upstream-guard.mts; exits UNLANDED_UPSTREAM_EXITS_REF).
unlanded_upstream() {
  node "${SCRIPT_DIR}/lib/unlanded-upstream-guard.mts" --repo "$REPO_ROOT" --base "$BASE_REF" --target "$BASE_SHA" \
    --branch "${1#refs/heads/}" --tip "$2" 2>&1
}

# run_kernel_review <dir> <base_sha>: independent kernel review lane (R3-05) over
# <base_sha>..HEAD of <dir>. Fast no-op on non-kernel ranges; fails closed on unreviewed kernel diffs.
# One path with merge-batch.mjs defaultKernelReview: lib/merge-train-kernel-review.mts diffs the range, keeps the
# kernel-lane paths and runs the trusted scripts/check-kernel-review.ts beside it, widening the manifest for new
# unmanifested kernel-lane files (trainKernelReview).
# BH16-01: ALWAYS the trusted copy beside this script, never <dir>'s own — a candidate branch must not be able to
# weaken the reviewer to self-approve.
run_kernel_review() {
  local dir="$1" base_sha="$2" rc=0 reviewer="${SCRIPT_DIR}/lib/merge-train-kernel-review.mts"
  if [[ ! -f "$reviewer" ]]; then
    echo "merge-stream: trusted kernel review entry missing (${reviewer}); failing closed" >&2
    return 1
  fi
  set +e
  if (( JSON_OUT == 1 )); then
    node "$reviewer" --root "$dir" --base "$base_sha" >&2
  else
    node "$reviewer" --root "$dir" --base "$base_sha"
  fi
  rc=$?
  set -e
  return "$rc"
}

# Docker boundary fidelity lane (<8s, $0 LLM): a merged diff touching the host <-> worker-container boundary runs
# tests/docker-boundary-fidelity.test.ts from the merged tree against the real kovo-worker:v4 image (umask-0077
# multi-UID /kovo-shared + /kovo-scratch, toolchain parity, abort orphan reaping, reviewer container reuse, Chromium
# seccomp). A host without Docker (the merge train's) runs it on a pool node, on an image of the merged worker/ tree:
# never a skip. A Docker host with no such image only logs a notice (CI docker-smoke runs the suite fail-closed).
DOCKER_FIDELITY_TEST="tests/docker-boundary-fidelity.test.ts"
DOCKER_FIDELITY_IMAGE="kovo-worker:v4"
DOCKER_FIDELITY_PATHS_RE='^(Dockerfile[^/]*|docker-compose[^/]*\.yml|worker/.+|src/server/runtime/.+|(.+/)?chromium-seccomp\.json'
DOCKER_FIDELITY_PATHS_RE+='|packages/cli/assets/docker-compose\.yml|src/server/discovery/repo-topology\.ts'
DOCKER_FIDELITY_PATHS_RE+='|src/server/core/scratch/shared-plane-files\.ts|src/server/verify/coding-prove/prove-shared-plane\.ts'
DOCKER_FIDELITY_PATHS_RE+='|src/server/orchestration/judged-attorney-(sandbox|shell)\.ts|src/server/engine/worker-shell-pool\.ts'
DOCKER_FIDELITY_PATHS_RE+="|src/server/engine/coding-swarm/(run-artifacts|spill-output|seam-surface)\.ts|${DOCKER_FIDELITY_TEST//./\\.})$"
# The real-engine fork suites are the ones whose header carries this tag with every image they start. A suite
# never pulls: a host without one of its images gives no verdict instead of a failure. One that boots real guests also
# carries the KVM tag: its guest cases skip, and so pass, on a host that is not told to require KVM. One that drives the
# host's own rootless Podman carries the Podman tag: a host without it gives no verdict.
WARM_FORK_SUITE_TAG=' * @landing-docker-images '
# Where a tagged suite may be, as git pathspecs; the same as `SUITE_FILES` of lib/mac-docker-suites.mts.
WARM_FORK_SUITE_FILES=('tests/*.test.ts' 'tests/*.test.mjs')
WARM_FORK_KVM_TAG_RE='^ \* @landing-requires-kvm$'
WARM_FORK_PODMAN_TAG_RE='^ \* @landing-requires-podman$'
WARM_FORK_DOCKER_PATHS_RE='^(src/server/lab-runner\.ts|src/server/runtime/lab/(vm/.+|sandbox-rule-(vm|image-stage)|lab-fork-(shared-mounts'
WARM_FORK_DOCKER_PATHS_RE+='|launch-pipeline|cloned-server[^/]*|pg-server|mysql-server|coordinator|snapshot[^/]*))\.ts'
WARM_FORK_DOCKER_PATHS_RE+='|packages/cli/src/runtime/(qmp|vm-(artifacts|manifests|download|archive))\.mjs'
WARM_FORK_DOCKER_PATHS_RE+='|tests/helpers/(fork-real-db-lab|vm-host-artifacts)\.ts)$'
# Container reuse: a wipe that refuses every container only shows up in a real one.
CONTAINER_POOL_TEST="tests/attorney-sandbox-wipe-docker.test.ts"
CONTAINER_POOL_PATHS_RE='^(src/server/orchestration/judged-attorney-sandbox\.ts|src/server/engine/worker-shell-pool\.ts'
CONTAINER_POOL_PATHS_RE+="|src/server/engine/coding-swarm/seam-workspace\.ts|${CONTAINER_POOL_TEST//./\\.})$"

# run_docker_fidelity <dir> <base_sha> <tip_sha> <landing|pre-queue>: 0 on PASS / no boundary diff, 75 (declared infra fault,
# no verdict) on a host fault (git diff, node pin helper, cd, no pool node), else the suite's exit code (a boundary diff with no suite
# in the merged tree fails closed).
# A lab fork or VM snapshot diff (WARM_FORK_DOCKER_PATHS_RE, or a tagged suite itself) first runs the tagged suites,
# whatever the state of the kovo-worker image, on pool nodes when this host lacks what one needs: a Docker daemon, an
# image, KVM or Podman (lib/merge-docker-suite.mts; no node is 75, never a skip), and their failure returns before the boundary
# suite.
# A suite that failed on a pool node ran on a second one before its exit gets here, so a 1 stands. One that ran out of its
# own time on both fails the diff that adds or changes it, and is no verdict (75) on any other diff.
# A container-pool diff (CONTAINER_POOL_PATHS_RE) then runs CONTAINER_POOL_TEST the same way, on a pool node too when
# this host's kovo-worker image is missing or stale.
# The tagged suites run side by side, and the first one the tree under test fails (exit 1, a repeated timeout of its own
# included) settles them all: the others are stopped, on their nodes too, and none starts again on a second node. A suite
# without a verdict (75: no node, daemon or image, a lost transport) stops nothing.
# Not so in a landing check that keeps records (KOVO_DOCKER_SUITE_RECORDS): a suite whose failure names its cases stops nothing
# either, here and in the lanes below, since main may have broken it (lib/merge-batch-known-red-container.mts asks beside them).
# DOCKER_LANE_WHOLE is 1 when every suite of the diff then ran to its end, and each that did not pass failed so.
# On a host without a Docker daemon the plain ones (lib/mac-docker-suites.mts) run side by side on one free Mac that the compute
# pool names for it, and its pass counts; whatever it does not pass goes to a pool node (lib/mac-docker-group.mts).
# The last argument is who asks, stated by the caller: on the pool a landing's suite is placed before a pre-queue one
# (lib/merge-docker-suite.mts `--lane`, which gives no verdict (75) without it).
# A pre-queue check gives way to a landing for the whole check: while a landing's suite runs or waits on the pool
# (lib/docker-landing-stand.mts) it starts none and stops those that run, and is no verdict (75), since the landing check
# of its own branch runs them all. A suite that failed before that keeps its failure. Landing suites never stop each other.
# DOCKER_GAVE_WAY is 1 when that is the only reason for the 75: no suite failed, none ended without a verdict of its own, and
# none was stopped after a first run that was no pass (its runner says so, lib/merge-docker-suite.mts `--second-run`).
# A failure leaves the suites that failed in DOCKER_FAILED_SUITES (none: the diff itself was refused before a suite ran);
# a suite that was stopped is not among them.
# merge-batch-landing.mts evals this text up to the first column-0 `}`: keep helpers nested (indented) in here.
run_docker_fidelity() {
  local dir="$1" base_sha="$2" tip_sha="$3" lane="${4:-}" rc=0 only_named=1 files touched wf_touched pool_touched
  # Shared by the pool picks of all suites of this check (lib/pool-events.mjs `jobId`).
  local lane_job="j-$$-${RANDOM}${RANDOM}"
  DOCKER_FAILED_SUITES=()
  # shellcheck disable=SC2034 # read by lib/pre-enqueue-docker-suites.mts
  DOCKER_GAVE_WAY=0
  # shellcheck disable=SC2034 # read by lib/merge-batch-landing.mts
  DOCKER_LANE_WHOLE=0
  if ! files="$(git -C "$dir" diff --name-only "$base_sha" "$tip_sha")"; then
    echo "merge-stream: docker boundary fidelity cannot diff ${base_sha:0:8}..${tip_sha:0:8}; no verdict (infra fault)" >&2
    return 75
  fi
  # run_pinned_docker_suite <node --test args...>: the suite's exit code from the merged tree, 75 on a host fault.
  run_pinned_docker_suite() {
    local rc=0
    set +e
    # `env -u NODE_TEST_CONTEXT`: an inherited node:test context makes `node --test` skip the file and exit 0 (silent pass).
    # The pinned node, not the distro one: an off-pin node:test can hang on pending promises until its timeout.
    (
      # SCRIPT_DIR is this script's dir: set at the top of merge-stream.sh, and by merge-batch-landing.mts's LANDING_SH
      # (which evals this function text in `bash -c`, where BASH_SOURCE is `main`). Fail closed, never the distro node.
      pin_helper="${SCRIPT_DIR:-}/lib/prefer-mise-node.sh"
      if [[ -z "${SCRIPT_DIR:-}" || ! -f "$pin_helper" ]]; then
        echo "merge-stream: cannot load ${pin_helper} (SCRIPT_DIR unset or wrong); no verdict (infra fault)" >&2
        exit 75
      fi
      cd "$dir" || exit 75
      # shellcheck source=lib/prefer-mise-node.sh
      . "${SCRIPT_DIR}/lib/prefer-mise-node.sh"
      declare -F prefer_mise_node >/dev/null || { echo "merge-stream: ${pin_helper} defines no prefer_mise_node" >&2; exit 75; }
      prefer_mise_node
      env -u NODE_TEST_CONTEXT KOVO_REQUIRE_DOCKER_TESTS=1 node --test "$@"
    ) >&2
    rc=$?
    set -e
    return "$rc"
  }
  # worker_image_gap: why this host's worker image cannot attest the merged tree, empty when it can. A stale image speaks
  # an older worker wire envelope. Same identity as scripts/worker-source-hash.sh (git tree hash of worker/) vs the
  # image's build-time label.
  worker_image_gap() {
    local want have
    if ! docker image inspect "$DOCKER_FIDELITY_IMAGE" >/dev/null 2>&1; then
      echo "no ${DOCKER_FIDELITY_IMAGE} on this host"
      return 0
    fi
    want="$(git -C "$dir" rev-parse --verify "${tip_sha}:worker" 2>/dev/null || true)"
    have="$(docker image inspect -f '{{ index .Config.Labels "kovo.worker.source_hash" }}' "$DOCKER_FIDELITY_IMAGE" \
      2>/dev/null || true)"
    [[ -n "$want" && "$have" == "$want" ]] ||
      echo "${DOCKER_FIDELITY_IMAGE} is stale (source_hash ${have:-<none>} != merged worker/ ${want:-<none>})"
  }
  local has_docker=0
  # docker_suite_gap <images> <kvm 0|1> <podman 0|1>: what a suite needs and this host lacks, empty when it can run here.
  # `kovo-worker:tree` is an image of this very worker/ tree.
  docker_suite_gap() {
    local image
    (( has_docker == 1 )) || { echo "no Docker daemon"; return 0; }
    (( $2 == 0 )) || [[ -r /dev/kvm && -w /dev/kvm ]] || { echo "no usable /dev/kvm"; return 0; }
    (( $3 == 0 )) || [[ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" == true ]] ||
      { echo "no usable rootless Podman"; return 0; }
    for image in $1; do
      if [[ "$image" == kovo-worker:tree ]]; then
        worker_image_gap
      elif ! docker image inspect "$image" >/dev/null 2>&1; then
        echo "no image ${image}"
      elif (( $3 == 1 )) && ! podman image exists "$image"; then
        echo "no image ${image} in Podman"
      fi
    done
  }
  # run_docker_suite <suite> <images>: its exit code, here or on a pool node when this host lacks what it needs (a node
  # without an image of this worker/ tree builds one).
  run_docker_suite() {
    if [[ ! -f "${dir}/$1" ]]; then
      echo "merge-stream: $1 missing from the merged tree; failing closed" >&2
      return 1
    fi
    local rev gap tag_re needs kvm podman hit_rc suite_rc=0
    # The base's tag too: a diff that untags a suite still answers for its guests.
    needs=""
    for tag_re in "$WARM_FORK_KVM_TAG_RE" "$WARM_FORK_PODMAN_TAG_RE"; do
      local need_it=0
      for rev in "$base_sha" "$tip_sha"; do
        hit_rc=0
        git -C "$dir" grep -q -G -e "$tag_re" "$rev" -- "$1" || hit_rc=$?
        if (( hit_rc > 1 )); then
          echo "merge-stream: cannot read the tags of $1 at ${rev:0:8}; no verdict (infra fault)" >&2
          return 75
        fi
        (( hit_rc != 0 )) || need_it=1
      done
      needs+="$need_it"
    done
    kvm="${needs:0:1}" podman="${needs:1:1}"
    gap="$(docker_suite_gap "$2" "$kvm" "$podman")"
    if [[ -z "$gap" ]]; then
      if (( kvm == 1 )); then
        KOVO_REQUIRE_KVM_TESTS=1 run_pinned_docker_suite "$1"
      else
        run_pinned_docker_suite "$1"
      fi
    elif [[ -f "${SCRIPT_DIR:-}/lib/merge-docker-suite.mts" ]]; then
      local need=()
      (( kvm == 0 )) || need+=(--require-kvm)
      (( podman == 0 )) || need+=(--require-podman)
      (( kvm + podman > 0 )) || need+=(${mac_args[@]+"${mac_args[@]}"})
      [[ -z "$second_dir" ]] || need+=(--second-run "${second_dir}/$1")
      KOVO_DOCKER_LANE_JOB_ID="$lane_job" node "${SCRIPT_DIR}/lib/merge-docker-suite.mts" --lane "$lane" --root "$dir" --images "$2" \
        ${need[@]+"${need[@]}"} --test "$1" >&2 ||
        suite_rc=$?
      (( suite_rc == 79 )) || return "$suite_rc" # 79: SUITE_TIMED_OUT_EXIT (lib/merge-infra-verdict.mts)
      if grep -qxF -e "$1" <<<"$files"; then
        echo "merge-stream: $1 ran out of time on two nodes and this diff changes it; failing closed" >&2
        return 1
      fi
      echo "merge-stream: $1 ran out of time on two nodes and this diff does not change it; no verdict" >&2
      return 75
    else
      echo "merge-stream: ${gap//$'\n'/, } for $1 here and no merge-docker-suite.mts beside this script;" \
        "no verdict (infra fault)" >&2
      return 75
    fi
  }
  # suite_processes <pid...>: these jobs and their descendants in this process group. A pool run keeps its ssh stream in a
  # group of its own, so that it can still end the job on its node.
  suite_processes() {
    ps -e -o pid= -o ppid= -o pgid= | awk -v jobs="$*" '
      { parent[$1] = $2; group[$1] = $3 }
      END {
        n = split(jobs, job, " ")
        for (i = 1; i <= n; i++) if (job[i] in parent) { own[job[i]] = 1; mine = group[job[i]] }
        do {
          more = 0
          for (p in parent) if (!(p in own) && (parent[p] in own) && group[p] == mine) { own[p] = 1; more = 1 }
        } while (more)
        for (p in own) print p
      }' | sort -n | paste -sd ' ' -
  }
  # stop_suites <pid...>: end the suites of these jobs as the end of the whole landing check does
  # (lib/merge-train-kernel-review-child.mts): SIGTERM, which a pool run passes on to its node, then SIGKILL after 30 s
  # (TRAIN_CHILD_KILL_AFTER_MS). They are frozen first: a suite runner that starts its pool run meanwhile would leave it
  # behind. Returns once every process is gone, a pool run its dead suite runner left included.
  stop_suites() {
    local left="" found deadline=$(( SECONDS + 30 ))
    while found="$(suite_processes "$@")"; [[ "$found" != "$left" ]]; do
      left="$found"
      # shellcheck disable=SC2086 # a list of pids
      kill -s STOP $left 2>/dev/null || true
    done
    # shellcheck disable=SC2086
    kill -s TERM $left 2>/dev/null || true
    # shellcheck disable=SC2086
    kill -s CONT $left 2>/dev/null || true
    wait "$@" 2>/dev/null || true
    while left="$(ps -o pid= -o stat= -p "${left// /,}" | awk '$2 !~ /^Z/ { print $1 }' | paste -sd ' ' -)"; [[ -n "$left" ]]; do
      if (( SECONDS >= deadline )); then
        # shellcheck disable=SC2086
        kill -s KILL $left 2>/dev/null || true
        return 0
      fi
      sleep 0.1
    done
  }
  # landing_stands: whether this is a pre-queue check and a landing's suite runs or waits. The first call asks for the
  # board's directory; a later one starts a process only when something is on the board, to see that its owner lives.
  local landings="" landings_asked=0
  local gives_way="a landing's Docker suites go first; no verdict: the landing check of this branch runs its suites"
  landing_stands() {
    local rc=0
    [[ "$lane" == pre-queue ]] || return 1
    (( landings_asked == 0 )) || { [[ -n "$landings" ]] && compgen -G "${landings}/*.json" >/dev/null; } || return 1
    landings_asked=1
    landings="$(node "${SCRIPT_DIR:-}/lib/docker-landing-stand.mts")" || rc=$?
    (( rc != 3 )) || return 0 # LANDING_STANDS_EXIT
    (( rc == 0 )) || { landings=""; echo "merge-stream: cannot tell whether a landing's suites run; this check goes on" >&2; }
    return 1
  }
  # names_its_cases <suite>: whether its runner left a failure with named cases in the records of this check.
  names_its_cases() {
    [[ -n "${KOVO_DOCKER_SUITE_RECORDS:-}" ]] && grep -qsxF -e "$1" "${KOVO_DOCKER_SUITE_RECORDS}/named-suites"
  }
  # run_docker_suites <what they check> <suite...>: run these (images: suite_images) side by side. 0, or the exit code that
  # stands. The caller waits for the slowest suite, not for their sum, and for none once one of them failed
  # without named cases (only_named=0, as after any other end that is no pass).
  # One process beside them runs the plain ones on a free Mac (lib/mac-docker-group.mts); each suite's runner waits for its
  # answer. It ends with the suites, and is waited for: it gives the Mac back clean.
  local -A suite_images=()
  run_docker_suites() {
    local what="$1" suite suite_rc i alive stands ended names rc=0 mac_group="" mac_dir="" mac_args=() second_dir=""
    local -A running=()
    shift
    ! landing_stands || { DOCKER_GAVE_WAY=1; echo "merge-stream: ${gives_way}" >&2; return 75; }
    if (( has_docker == 0 )) && [[ -f "${SCRIPT_DIR:-}/lib/mac-docker-group.mts" ]] && mac_dir="$(mktemp -d)"; then
      node "${SCRIPT_DIR}/lib/mac-docker-group.mts" --lane "$lane" --repo "$dir" --base "$base_sha" --tip "$tip_sha" \
        --answers "$mac_dir" "$@" >&2 &
      mac_group=$!
      mac_args=(--mac-answers "$mac_dir" --mac-group "$mac_group")
    fi
    # Only a pre-queue check gives way. Without the directory nobody can tell a second run, so no suite only gave way.
    [[ "$lane" != pre-queue ]] || second_dir="$(mktemp -d)" || second_dir=""
    for suite in "$@"; do
      run_docker_suite "$suite" "${suite_images[$suite]}" &
      running["$!"]="$suite"
    done
    while (( ${#running[@]} > 0 )); do
      # The landing first, then the suites: one that ended before the landing was seen has its own exit code read below.
      stands=0
      ! landing_stands || stands=1
      # Not `wait -n`: before bash 5.3 it knows no job that ended before the call. `wait <pid>` keeps every exit code.
      alive=" $(jobs -pr | paste -sd ' ' -) " ended=""
      for i in "${!running[@]}"; do
        [[ "$alive" == *" $i "* ]] || { ended="$i"; break; }
      done
      if [[ -z "$ended" ]]; then
        (( stands == 1 )) || { sleep 0.1; continue; }
        names="$(printf '%s\n' "${running[@]}" | sort | paste -sd, -)"
        stop_suites "${!running[@]}" ${mac_group:+"$mac_group"}
        echo "merge-stream: stopped ${names}: ${gives_way}" >&2
        (( rc == 0 )) || break
        rc=75 DOCKER_GAVE_WAY=1
        # One that ended by itself just before the stop has an exit code of its own, not that of a stop (TERM, KILL).
        for i in "${!running[@]}"; do
          suite_rc=0
          wait "$i" || suite_rc=$?
          (( suite_rc != 0 )) || continue
          [[ " 143 137 " == *" ${suite_rc} "* && -n "$second_dir" && ! -e "${second_dir}/${running[$i]}" ]] || DOCKER_GAVE_WAY=0
        done
        break
      fi
      suite_rc=0
      wait "$ended" || suite_rc=$?
      suite="${running[$ended]}"
      unset "running[$ended]"
      (( suite_rc != 0 )) || continue
      echo "merge-stream: ${what} (${suite}) exited ${suite_rc}" >&2
      if (( suite_rc == 1 )); then
        rc=1
        DOCKER_FAILED_SUITES=("$suite" "${DOCKER_FAILED_SUITES[@]}")
        ! names_its_cases "$suite" || continue
        only_named=0
        (( ${#running[@]} > 0 )) || break
        echo "merge-stream: ${suite} failed; stopping $(printf '%s\n' "${running[@]}" | sort | paste -sd, -)" >&2
        stop_suites "${!running[@]}" ${mac_group:+"$mac_group"}
        break
      fi
      only_named=0
      (( suite_rc == 75 )) || DOCKER_FAILED_SUITES+=("$suite")
      # A suite's own failure outranks another's missing verdict (75).
      (( rc != 0 && rc != 75 )) || rc="$suite_rc"
    done
    [[ -z "$mac_group" ]] || wait "$mac_group" || true
    [[ -z "$mac_dir" ]] || rm -rf "$mac_dir"
    [[ -z "$second_dir" ]] || rm -rf "$second_dir"
    return "$rc"
  }
  # run_lane <what they check> <suite...>: run these into `rc`, where an earlier failure stays; 0 when the next lane runs too.
  run_lane() {
    local lane_rc=0
    run_docker_suites "$@" || lane_rc=$?
    (( rc != 0 )) || rc="$lane_rc"
    (( lane_rc == 0 || (lane_rc == 1 && only_named == 1) ))
  }
  # A diff to a tagged suite runs it as well, whatever else it touches.
  local tests="" test_files=() tagged="" tag_rc=0
  tests="$(git -C "$dir" diff --name-only "$base_sha" "$tip_sha" -- "${WARM_FORK_SUITE_FILES[@]}")" || tag_rc=2
  if [[ -n "$tests" ]]; then
    mapfile -t test_files <<<"$tests"
    tagged="$(git -C "$dir" grep -l -G -e "^${WARM_FORK_SUITE_TAG/\*/[*]}" "$base_sha" "$tip_sha" -- "${test_files[@]}")" || tag_rc=$?
  fi
  if (( tag_rc > 1 )); then
    echo "merge-stream: cannot read the tags of the changed tests; no verdict (infra fault)" >&2
    return 75
  fi
  wf_touched="$({ printf '%s\n' "$files" | grep -E "$WARM_FORK_DOCKER_PATHS_RE"; printf '%s\n' "$tagged"; } |
    awk '{ sub(/^[0-9a-f]+:/, "") } $0 != "" && !seen[$0]++' | paste -sd, - || true)"
  # `|| true`: no boundary match (grep exit 1) / early `head` close must not trip the caller's pipefail.
  touched="$(printf '%s\n' "$files" | grep -E "$DOCKER_FIDELITY_PATHS_RE" | head -n 3 | paste -sd, - || true)"
  pool_touched="$(printf '%s\n' "$files" | grep -E "$CONTAINER_POOL_PATHS_RE" | paste -sd, - || true)"
  [[ -n "$wf_touched$pool_touched$touched" ]] || return 0
  ! landing_stands || { DOCKER_GAVE_WAY=1; echo "merge-stream: ${gives_way}" >&2; return 75; }
  # A caller with no worktree of the tip defines this hook to make one and point `dir` at it, now that a suite needs it.
  ! declare -F docker_lane_checkout >/dev/null || docker_lane_checkout || return 75
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then has_docker=1; fi
  if [[ -n "$wf_touched" ]]; then
    echo "== merge-stream: warm-fork docker resets (${wf_touched})" >&2
    local rev hits hit suite images i suites=()
    # The base's suites too: a diff that deletes or untags one still answers for it.
    for rev in "$base_sha" "$tip_sha"; do
      i=0
      hits="$(git -C "$dir" grep -G -e "^${WARM_FORK_SUITE_TAG/\*/[*]}" "$rev" -- "${WARM_FORK_SUITE_FILES[@]}")" || i=$?
      if (( i > 1 )); then
        echo "merge-stream: cannot list the warm-fork docker suites at ${rev:0:8}; no verdict (infra fault)" >&2
        return 75
      fi
      while IFS= read -r hit; do
        [[ -n "$hit" ]] || continue
        hit="${hit#"$rev":}"
        suite="${hit%%:*}"
        images="${hit#*"$WARM_FORK_SUITE_TAG"}"
        [[ -n "${suite_images[$suite]:-}" ]] || suites+=("$suite")
        suite_images["$suite"]="$images"
      done <<<"$hits"
    done
    if (( ${#suites[@]} == 0 )); then
      echo "merge-stream: no test carries '${WARM_FORK_SUITE_TAG# \* }'; failing closed" >&2
      return 1
    fi
    run_lane "warm-fork docker resets" "${suites[@]}" || return "$rc"
  fi
  if [[ -n "$pool_touched" ]]; then
    echo "== merge-stream: container pool reuse (${pool_touched})" >&2
    suite_images["$CONTAINER_POOL_TEST"]=kovo-worker:tree
    run_lane "container pool reuse" "$CONTAINER_POOL_TEST" || return "$rc"
  fi
  [[ -n "$touched" ]] || { DOCKER_LANE_WHOLE=1; return "$rc"; }
  if (( has_docker == 0 )); then
    echo "== merge-stream: docker boundary fidelity (${touched}) on a pool node" >&2
    suite_images["$DOCKER_FIDELITY_TEST"]=kovo-worker:tree
    run_lane "docker boundary fidelity" "$DOCKER_FIDELITY_TEST" || return "$rc"
    DOCKER_LANE_WHOLE=1
    return "$rc"
  fi
  (( rc == 0 )) || return "$rc" # what runs on this host itself leaves no record
  DOCKER_FAILED_SUITES=("$DOCKER_FIDELITY_TEST") # read only when what follows fails
  local gap
  gap="$(worker_image_gap)"
  if [[ -n "$gap" ]]; then
    echo "merge-stream: notice — boundary diff (${touched}) but ${gap}; docker boundary fidelity skipped" >&2
    return 0
  fi
  if [[ ! -f "${dir}/${DOCKER_FIDELITY_TEST}" ]]; then
    echo "merge-stream: ${DOCKER_FIDELITY_TEST} missing from the merged tree; failing closed" >&2
    return 1
  fi
  echo "== merge-stream: docker boundary fidelity (${touched})" >&2
  run_pinned_docker_suite --test-timeout=60000 "$DOCKER_FIDELITY_TEST"
}

# stamp_merge_gate_note <base_sha> <merged_sha>: `merge-gate: PASS <digest> <tree-sha>` on the
# merged SHA BEFORE fast-forwarding so .githooks/reference-transaction accepts the update.
stamp_merge_gate_note() {
  local base_sha="$1" merged_sha="$2" tree_sha digest
  tree_sha="$(git -C "$REPO_ROOT" rev-parse --verify "${merged_sha}^{tree}")"
  digest="$(
    if command -v sha256sum >/dev/null 2>&1; then
      printf '%s|%s|%s|%s' "$base_sha" "$merged_sha" "$tree_sha" "$GATE_CMD" | sha256sum | awk '{print $1}'
    else
      node -e 'const c=require("node:crypto");console.log(c.createHash("sha256").update(process.argv[1]).digest("hex"))' "${base_sha}|${merged_sha}|${tree_sha}|${GATE_CMD}"
    fi
  )"
  local -a id_args=()
  if [[ -z "${GIT_COMMITTER_NAME:-}" || -z "${GIT_AUTHOR_NAME:-}" ]] && [[ -z "$(git -C "$REPO_ROOT" config --get user.name 2>/dev/null || true)" ]]; then
    id_args+=(-c user.name="kovo-merge-stream")
  fi
  if [[ -z "${GIT_COMMITTER_EMAIL:-}" || -z "${GIT_AUTHOR_EMAIL:-}" ]] && [[ -z "$(git -C "$REPO_ROOT" config --get user.email 2>/dev/null || true)" ]]; then
    id_args+=(-c user.email="merge-stream@kovo.local")
  fi
  git -C "$REPO_ROOT" ${id_args[@]+"${id_args[@]}"} notes --ref=refs/notes/merge-gate add -f -m "merge-gate: PASS ${digest} ${tree_sha}" "$merged_sha" >/dev/null 2>&1
}

# check_push <new_sha>: may the commit that is about to become BASE_REF be pushed? Asked before BASE_REF moves, so a
# refused commit never stays on it, where it would stop every later landing. Sets FF_STATUS / FF_REASON.
check_push() {
  local rc=0
  (( AUTO_PUSH == 1 || CHECK_PUSH == 1 )) || return 0
  node "${SCRIPT_DIR}/lib/public-push-cli.mts" --repo "$REPO_ROOT" --branch "$BASE_REF" --check "$1" >&2 || rc=$?
  (( rc == 0 )) && return 0
  if (( rc == 3 )); then
    FF_STATUS="PRIVATE_CONTENT"; FF_REASON="private content in the commits to push (log: LANDING_PUSH_BLOCKED); '${BASE_REF}' untouched, nothing pushed"
  else
    FF_STATUS="PRIVATE_UNCHECKED"; FF_REASON="private content not checked, no verdict on the branch (rc=${rc}, log: LANDING_PUSH_BLOCKED); '${BASE_REF}' untouched, nothing pushed"
  fi
  return 1
}

# fast_forward_base <old_sha> <new_sha> <label>: CAS fast-forward of refs/heads/BASE_REF.
# On failure sets FF_STATUS / FF_REASON and returns 1.
FF_STATUS=""
FF_REASON=""
REF_LOCK_FILE="${REPO_COMMON_DIR:+${REPO_COMMON_DIR}/kovo-ref-update.lock}"

# The CAS compare + ref update runs under a short repo-wide flock (shared with merge-batch.mjs) so two
# concurrent landings can never both pass the BASE_MOVED check. The lock is NEVER held across a gate.
fast_forward_base() {
  local old_sha="$1" new_sha="$2" label="$3" lock_fd="" rc=0
  FF_STATUS=""; FF_REASON=""
  [[ "$new_sha" == "$old_sha" ]] && return 0
  check_push "$new_sha" || return 1
  if [[ -n "$REF_LOCK_FILE" ]] && command -v flock >/dev/null 2>&1; then
    { exec {lock_fd}>>"$REF_LOCK_FILE"; } 2>/dev/null || lock_fd=""
    if [[ -n "$lock_fd" ]] && ! flock -w "${KOVO_REF_LOCK_WAIT_SEC:-10}" "$lock_fd"; then
      exec {lock_fd}>&-
      FF_STATUS="FF_FAILED"; FF_REASON="timed out waiting for ref-update lock ${REF_LOCK_FILE}; '${BASE_REF}' untouched"
      return 1
    fi
  fi
  fast_forward_base_locked "$old_sha" "$new_sha" "$label" || rc=$?
  if [[ -n "$lock_fd" ]]; then
    flock -u "$lock_fd" 2>/dev/null || true
    exec {lock_fd}>&-
  fi
  return "$rc"
}

fast_forward_base_locked() {
  local old_sha="$1" new_sha="$2" label="$3" current base_wt="" wt_path="" line
  current="$(git -C "$REPO_ROOT" rev-parse --verify "refs/heads/${BASE_REF}^{commit}" 2>/dev/null || true)"
  if [[ -z "$current" ]]; then
    FF_STATUS="FAIL"; FF_REASON="base ref 'refs/heads/${BASE_REF}' is not a local branch; cannot fast-forward"
    return 1
  fi
  if [[ "$current" != "$old_sha" ]]; then
    FF_STATUS="BASE_MOVED"; FF_REASON="'${BASE_REF}' moved from ${old_sha:0:8} to ${current:0:8} while gate ran; re-run merge-stream.sh"
    return 1
  fi
  if [[ "$SERIALIZE_GATE" != "1" ]] && (( TRAIN == 0 )); then
    say "== merge-stream: speculative gate base ${old_sha:0:8} still current (merge lock: ${MERGE_LOCK_STATE:-disabled}, waited ${MERGE_LOCK_WAIT_S}s); stamping + fast-forwarding"
  fi
  # Stamp refs/notes/merge-gate on the merged SHA BEFORE the ref update (the reference-transaction
  # hook verifies it) and only AFTER the CAS check, under the same ref-update lock, so a concurrent
  # lander can never interleave its note write with ours.
  if ! stamp_merge_gate_note "$old_sha" "$new_sha"; then
    FF_STATUS="FAIL"; FF_REASON="could not stamp refs/notes/merge-gate on ${new_sha:0:8}; '${BASE_REF}' untouched"
    return 1
  fi

  # Find if refs/heads/$BASE_REF is checked out in any worktree.
  while IFS= read -r line; do
    case "$line" in
      worktree\ *) wt_path="${line#worktree }" ;;
      branch\ *)
        if [[ "${line#branch }" == "refs/heads/${BASE_REF}" ]]; then
          base_wt="$wt_path"
          break
        fi
        ;;
      "") wt_path="" ;;
    esac
  done < <(git -C "$REPO_ROOT" worktree list --porcelain)

  if [[ -n "$base_wt" ]]; then
    local ff_ok=1
    if (( JSON_OUT == 1 )); then
      git -C "$base_wt" merge --ff-only "$new_sha" >/dev/null 2>&1 || ff_ok=0
    else
      git -C "$base_wt" merge --ff-only "$new_sha" || ff_ok=0
    fi
    if (( ff_ok == 0 )); then
      FF_STATUS="FF_FAILED"; FF_REASON="git merge --ff-only failed in worktree '${base_wt}'"
      return 1
    fi
  else
    if ! git -C "$REPO_ROOT" update-ref -m "merge-stream: Fast-forward ${label}" "refs/heads/${BASE_REF}" "$new_sha" "$old_sha"; then
      FF_STATUS="FF_FAILED"; FF_REASON="git update-ref refs/heads/${BASE_REF} ${old_sha:0:8} -> ${new_sha:0:8} refused (main-ref guard or concurrent update)"
      return 1
    fi
  fi
  return 0
}

# ---------------------------------------------------------------------------------------------
# Shared merge lock
# ---------------------------------------------------------------------------------------------

MERGE_LOCK_NAME="kovo-dispatch-merge.lock"
MERGE_LOCK_WAIT_S=0

# resolve_merge_lock_path: --merge-lock / KOVO_MERGE_LOCK_DIR (dir | off), default
# <git-common-dir>/kovo-dispatch-merge.lock (the lock scripts/kovo-dispatch.mjs serializes merges on).
resolve_merge_lock_path() {
  [[ -z "$MERGE_LOCK_STATE" ]] || return 0
  case "$MERGE_LOCK_DIR" in
    off|none|0|false) MERGE_LOCK_PATH="" ;;
    "") MERGE_LOCK_PATH="${REPO_COMMON_DIR:+${REPO_COMMON_DIR}/${MERGE_LOCK_NAME}}" ;;
    *) MERGE_LOCK_PATH="$MERGE_LOCK_DIR" ;;
  esac
}

# The dispatcher helper serializes lock mutations. A held lock is inherited ONLY through the lease its holder handed
# this process (KOVO_MERGE_LOCK_TOKEN naming the live owner's exact pid + nonce); any other caller, including a
# descendant of the holder, waits as a normal contender. A dead holder's lock is reclaimed by the helper.
acquire_merge_lock() {
  [[ -n "$MERGE_LOCK_PATH" && -z "$MERGE_LOCK_STATE" ]] || return 0
  local timeout="${KOVO_MERGE_LOCK_WAIT_SEC:-3600}" start result state owner reaped announced=0 prefix=""
  if [[ -n "$MERGE_LOCK_LEASE" ]]; then
    result="$(KOVO_MERGE_LOCK_TOKEN="$MERGE_LOCK_LEASE" node "${SCRIPT_DIR}/lib/kovo-dispatch-merge-lock.mjs" \
      holds "$MERGE_LOCK_PATH")" || result="not-held lease check failed"
    read -r state owner <<<"$result"
    if [[ "$state" == "held" ]]; then
      MERGE_LOCK_STATE="inherited"
      say "== merge-stream: merge lock ${MERGE_LOCK_PATH} inherited from its holder pid ${owner} (explicit lease)"
      return 0
    fi
    say "== merge-stream: merge lock lease rejected (${result#not-held }); contending for ${MERGE_LOCK_PATH} normally"
    MERGE_LOCK_LEASE=""
  fi
  [[ "$timeout" =~ ^[0-9]+$ ]] || timeout=3600
  start="$(date +%s)"
  while :; do
    if ! result="$(node "${SCRIPT_DIR}/lib/kovo-dispatch-merge-lock.mjs" acquire "$MERGE_LOCK_PATH" "$$")"; then
      MERGE_LOCK_WAIT_S=$(( $(date +%s) - start ))
      return 1
    fi
    read -r state owner reaped <<<"$result"
    if [[ "$state" == "owned" ]]; then
      MERGE_LOCK_NONCE="$owner"
      MERGE_LOCK_STATE="owned"
      if [[ -n "$reaped" ]]; then
        say "== merge-stream: reclaiming orphaned merge lock ${MERGE_LOCK_PATH} (owner pid ${reaped} gone)"
      fi
      break
    fi
    # Announce BEFORE the timeout check: `date +%s` is whole-second, so a short wait can expire on
    # the first live-holder observation and must still report that it waited on the lock.
    if (( announced == 0 )); then
      [[ "${SERIALIZE_GATE:-0}" != "1" ]] && prefix="speculative gate PASSED; "
      say "== merge-stream: ${prefix}waiting for merge lock ${MERGE_LOCK_PATH} (held by pid ${owner:-unknown})"
      announced=1
    fi
    if (( $(date +%s) - start >= timeout )); then
      MERGE_LOCK_WAIT_S=$(( $(date +%s) - start ))
      return 1
    fi
    sleep 0.2
  done
  MERGE_LOCK_WAIT_S=$(( $(date +%s) - start ))
  return 0
}

# Merge-train queue lock: the consumer flock (+ `.owner` pid file) that merge-queue-daemon.mjs passes and rolling
# merge-batch cycles (lib/merge-train-queue.mjs) hold while they gate + land. Holding it here pauses merge-batch
# landings while this script gates + lands, so merge-batch can no longer fast-forward the base underneath us
# (BASE_MOVED). A holder running us as its merge command (the daemon) is inherited ONLY through the
# KOVO_QUEUE_LOCK_TOKEN lease it handed this process, verified against the live `.owner` record and flock; any other
# caller, a descendant of the holder included, contends normally. Every acquire goes through the one consumer-flock
# helper (lib/merge-train-consumer-flock.mts `hold`), which yields to a waiting operator `--fast-lane`
# (YIELD_FAST_LANE) instead of grabbing the flock ahead of it. The flock lives in that dedicated holder process with
# every inherited fd closed, so gate children never pin it; the holder exits when released or when this PID dies
# (it survives the same-PID BASE_MOVED re-exec, which carries it).
CONSUMER_FLOCK_CLI="${SCRIPT_DIR}/lib/merge-train-consumer-flock.mts"
acquire_queue_lock() {
  [[ -z "$QUEUE_LOCK_STATE" ]] || return 0
  local lock="" owner="" ready="" start announced="" result="" state="" seen=""
  local timeout="${KOVO_MERGE_LOCK_WAIT_SEC:-3600}"
  [[ "$timeout" =~ ^[0-9]+$ ]] || timeout=3600
  if ! lock="$(node "$CONSUMER_FLOCK_CLI" path "$STATE_DIR")"; then
    LANDING_LOCK_REASON="merge-train queue lock path unresolved for ${STATE_DIR}"
    return 1
  fi
  if [[ -n "$QUEUE_LOCK_LEASE" ]]; then
    result="$(KOVO_QUEUE_LOCK_TOKEN="$QUEUE_LOCK_LEASE" node "${SCRIPT_DIR}/lib/kovo-dispatch-merge-lock.mjs" \
      holds-queue "$lock")" || result="not-held lease check failed"
    read -r state owner <<<"$result"
    if [[ "$state" == "held" ]]; then
      QUEUE_LOCK_STATE="inherited"
      say "== merge-stream: merge-train queue lock ${lock} inherited from its holder pid ${owner} (explicit lease)"
      return 0
    fi
    say "== merge-stream: queue lock lease rejected (${result#not-held }); contending for ${lock} normally"
    QUEUE_LOCK_LEASE=""
  fi
  mkdir -p "$STATE_DIR"
  ready="$(mktemp "${TMPDIR:-/tmp}/kovo-queue-lock.XXXXXX")"
  start="$(date +%s)"
  bash -c 'for f in /dev/fd/*; do n="${f##*/}"; (( n > 2 )) && eval "exec ${n}>&-"; done; exec node "$@"' \
    merge-queue-lock "$CONSUMER_FLOCK_CLI" hold "$STATE_DIR" "$$" "$ready" "$timeout" </dev/null >/dev/null 2>&1 &
  # Pending: the EXIT trap (release_merge_lock -> release_queue_lock) now kills the holder and removes $ready.
  QUEUE_LOCK_HOLDER=$!
  QUEUE_LOCK_STATE="pending"
  QUEUE_LOCK_READY="$ready"
  while [[ "$(<"$ready")" != locked ]]; do
    if ! kill -0 "$QUEUE_LOCK_HOLDER" 2>/dev/null && [[ "$(<"$ready")" != locked ]]; then
      seen="$(<"$ready")"
      rm -f -- "$ready"
      QUEUE_LOCK_HOLDER=""
      QUEUE_LOCK_STATE=""
      QUEUE_LOCK_READY=""
      QUEUE_LOCK_WAIT_S=$(( $(date +%s) - start ))
      LANDING_LOCK_REASON="merge-train queue lock ${lock} not acquired after ${QUEUE_LOCK_WAIT_S}s${seen:+ (${seen})}"
      return 1
    fi
    # Announce once per state: the lock held elsewhere, then (separately) a yield to a waiting fast lane.
    seen="$(<"$ready")"
    case "$seen" in
      waiting\ *)
        [[ "$announced" == *w* ]] ||
          say "== merge-stream: waiting for merge lock ${lock} (merge-train queue; held by pid ${seen#waiting })"
        announced+=w ;;
      YIELD_FAST_LANE\ *)
        [[ "$announced" == *y* ]] || say "== merge-stream: ${seen} (queue lock ${lock} left to the waiting fast lane)"
        announced+=y ;;
    esac
    sleep 0.1
  done
  rm -f -- "$ready"
  QUEUE_LOCK_READY=""
  QUEUE_LOCK_STATE="owned"
  QUEUE_LOCK_WAIT_S=$(( $(date +%s) - start ))
  return 0
}

release_queue_lock() {
  # Any holder we spawned (owned OR still pending) dies with us; once locked it removes its own `.owner` on SIGTERM.
  if [[ -n "$QUEUE_LOCK_HOLDER" && "$QUEUE_LOCK_STATE" != "inherited" ]]; then
    pkill -TERM -P "$QUEUE_LOCK_HOLDER" 2>/dev/null || true
    kill "$QUEUE_LOCK_HOLDER" 2>/dev/null || true
  fi
  [[ -z "$QUEUE_LOCK_READY" ]] || rm -f -- "$QUEUE_LOCK_READY"
  QUEUE_LOCK_STATE=""
  QUEUE_LOCK_HOLDER=""
  QUEUE_LOCK_READY=""
  return 0
}

# acquire_landing_locks: queue lock FIRST, then the dispatch merge lock (the daemon's order: its queue
# lock is taken before its merge-stream child takes the merge lock), so the two never deadlock.
acquire_landing_locks() {
  acquire_queue_lock || return 1
  if ! acquire_merge_lock; then
    LANDING_LOCK_REASON="merge lock ${MERGE_LOCK_PATH} not acquired after ${MERGE_LOCK_WAIT_S}s"
    return 1
  fi
  return 0
}

# Atomically update BOTH host incremental `tsc` seeds (main + strict, each + `.origin.json`, `.sha` = landed tip)
# AFTER PASS + fast-forward via scripts/lib/tsc-seed.mts promote (same contract as merge-batch.mjs): a degenerate stub
# or another TypeScript version's buildinfo is never promoted, and only a `main` base (or explicit
# KOVO_TSC_CACHE_FILE) is. A refusal is printed on stderr (never fails the merge).
refresh_tsc_seed() {
  [[ -s "${WORKTREE_DIR}/.kovo/tsc.tsbuildinfo" ]] || return 0
  local tip
  tip="$(git -C "$WORKTREE_DIR" rev-parse --verify HEAD 2>/dev/null)" || return 0
  node "${SCRIPT_DIR}/lib/tsc-seed.mts" promote --root "$WORKTREE_DIR" --sha "$tip" --base "$BASE_REF" >/dev/null || true
  return 0
}

# sync_priorities: refresh the machine-generated live-status.md right after BASE_REF moved
# (scripts/sync-priorities.mjs, ~50ms, $0 LLM). Best-effort: never fails or slows the merge.
# Curated plans in priorities.md are never touched. The output sits in the merge-train queue dir
# (kovo-state-dir.mts `queue`: KOVO_STATE_DIR, else the gate dir), so a sandboxed state dir (tests)
# never writes the host's live-status.md.
sync_priorities() {
  local script="${REPO_ROOT}/scripts/sync-priorities.mjs" queue_dir
  [[ -f "$script" ]] && command -v node >/dev/null 2>&1 || return 0
  queue_dir="$(node "${SCRIPT_DIR}/lib/kovo-state-dir.mts" queue)" || return 0
  local -a out_args=(--out "${queue_dir}/live-status.md")
  node "$script" --quiet --repo "$REPO_ROOT" "${out_args[@]}" </dev/null >/dev/null || true
  return 0
}

# sync_remote_main <sha>: fire-and-forget incremental sync of the new `main` to the remote pool nodes
# (scripts/sync-remote-main.mjs --async detaches immediately). Skipped for non-main bases, under
# KOVO_NO_REMOTE_SYNC=1 (tests), and in repos without the script (isolated temp repos).
sync_remote_main() {
  local sha="$1" script="${REPO_ROOT}/scripts/sync-remote-main.mjs"
  [[ "$BASE_REF" == "main" && "${KOVO_NO_REMOTE_SYNC:-0}" != "1" && -f "$script" ]] || return 0
  command -v node >/dev/null 2>&1 || return 0
  node "$script" --async --branch "$BASE_REF" --sha "$sha" </dev/null >/dev/null 2>&1 || true
  return 0
}

# post_landing_hooks: opt-in (--push / --sync-warm-farm) actions that run ONLY after BASE_REF was
# fast-forwarded on a PASS gate. Both are non-fatal: the local landing already happened, so a rejected
# push or an offline warm-farm host only warns (on the real stderr in quiet mode) and never flips the
# result. HOOK_NOTES collects `push=ok|failed sync=ok|offline|failed` for the final status line.
hook_warn() {
  local msg="merge-stream: warning: $*"
  printf '%s\n' "$msg" >&2
  if [[ "$ERR_FD" != "2" ]]; then printf '%s\n' "$msg" >&"$ERR_FD" || true; fi  # quiet mode: also the real stderr
}
post_landing_hooks() {
  local rc=0 sync_bin
  (( AUTO_PUSH == 1 || AUTO_SYNC_FARM == 1 )) || return 0
  release_merge_lock  # BASE_REF already landed: never hold peers' merge lock across a push / ssh round-trip
  if (( AUTO_PUSH == 1 )); then
    if node "${SCRIPT_DIR}/lib/public-push-cli.mts" --repo "$REPO_ROOT" --branch "$BASE_REF" >&2; then
      HOOK_NOTES+=" push=ok"
    else
      rc=$?
      HOOK_NOTES+=" push=failed"
      if (( rc == 3 || rc == 75 )); then
        hook_warn "--push: refused before the push, private content or no usable sources (log: LANDING_PUSH_BLOCKED); '${BASE_REF}' landed locally — never push it by hand"
      else
        hook_warn "--push: push of ${BASE_REF} to origin failed (rc=${rc}); '${BASE_REF}' landed locally — push manually"
      fi
    fi
  fi
  if (( AUTO_SYNC_FARM == 1 )); then
    sync_bin="${KOVO_SYNC_WARM_FARM_BIN:-${SCRIPT_DIR}/sync-warm-farm.sh}"
    rc=0
    (cd "$REPO_ROOT" && bash "$sync_bin" --ref "$BASE_REF" </dev/null >&2) || rc=$?
    case "$rc" in
      0) HOOK_NOTES+=" sync=ok" ;;
      75) HOOK_NOTES+=" sync=offline"; hook_warn "--sync-warm-farm: warm-farm host unreachable; skipped (local merge unaffected)" ;;
      *) HOOK_NOTES+=" sync=failed"; hook_warn "--sync-warm-farm: sync-warm-farm.sh exited ${rc}; local merge unaffected" ;;
    esac
  fi
  return 0
}

# retry_on_base_moved: single-branch only. When BASE_REF moved while the gate ran and a retry is left,
# release every resource (slot flock, temp dirs, quiet-log redirection) and re-exec this script with the
# original arguments so the stream is re-merged onto the NEW base and re-gated. Returns only when no
# retry applies.
retry_on_base_moved() {
  [[ "$FF_STATUS" == "BASE_MOVED" ]] && (( BASE_MOVED_RETRIES > 0 )) || return 0
  local note
  note="merge-stream: notice — ${FF_REASON}; BASE_MOVED retry $(( MAX_BASE_MOVED_RETRIES - BASE_MOVED_RETRIES + 1 ))/${MAX_BASE_MOVED_RETRIES}: re-merging '${STREAM_REF}' onto the new '${BASE_REF}' and re-gating"
  log_status_line "$note"
  release_merge_gate_lease
  cleanup
  trap - EXIT
  if [[ -n "$SLOT_FD" ]]; then exec {SLOT_FD}>&-; fi
  [[ -n "$RUN_TMPDIR" ]] && unset TMPDIR
  if [[ "$OUT_FD" != "1" ]]; then exec 1>&"$OUT_FD" {OUT_FD}>&-; fi
  if [[ "$ERR_FD" != "2" ]]; then exec 2>&"$ERR_FD" {ERR_FD}>&-; fi
  printf '%s\n' "$note" >&2
  # An OWNED merge lock is carried across the exec (same PID keeps owning it), so the re-merge +
  # re-gate onto the moved base runs under the lock and lock-respecting peers cannot move it again.
  # The merge-train queue lock holder follows this PID, so it is carried the same way.
  # An inherited merge / queue lock re-carries the holder's lease (handed to this PID, which the exec keeps).
  local carry="" queue_carry="" lease_carry="" queue_lease_carry=""
  [[ "$MERGE_LOCK_STATE" == "owned" ]] && carry="$MERGE_LOCK_PATH"
  [[ "$MERGE_LOCK_STATE" == "inherited" ]] && lease_carry="$MERGE_LOCK_LEASE"
  [[ "$QUEUE_LOCK_STATE" == "owned" ]] && queue_carry="$QUEUE_LOCK_HOLDER"
  [[ "$QUEUE_LOCK_STATE" == "inherited" ]] && queue_lease_carry="$QUEUE_LOCK_LEASE"
  exec env KOVO_MERGE_BASE_MOVED_RETRIES="$(( BASE_MOVED_RETRIES - 1 ))" _KOVO_MERGE_STREAM_T0="$t0" \
    _KOVO_MERGE_LOCK_OWNED="$carry" _KOVO_MERGE_LOCK_NONCE="$MERGE_LOCK_NONCE" _KOVO_QUEUE_LOCK_HOLDER="$queue_carry" \
    KOVO_MERGE_LOCK_TOKEN="$lease_carry" KOVO_QUEUE_LOCK_TOKEN="$queue_lease_carry" \
    bash "$SCRIPT_PATH" "${ORIG_ARGS[@]}"
}

merge_args_base() {
  MERGE_ARGS=(merge --no-edit)
}

# manifest_conflict_regen <pre-merge-sha> <ref>: the conflicted merge in WORKTREE_DIR completes only when every
# conflicted path is a registered generated JSON (MANIFEST_AUTO_REGEN on stderr) via
# scripts/lib/merge-train-manifest-conflict.mts; otherwise the worktree is reset. Returns 0 resolved, 1 the conflict
# verdict, 75 when the resolver named no verdict (infra fault / crash, classified by rc_verdict; REGEN_FAULT names it):
# the caller reports GATE_UNAVAILABLE (retried), never a conflict (QA aa7824a8a).
REGEN_FAULT=""
manifest_conflict_regen() {
  local rc=0 v
  REGEN_FAULT=""
  node "${SCRIPT_DIR}/lib/merge-train-manifest-conflict.mts" --worktree "$WORKTREE_DIR" --base "$1" \
    --branch "$2" --deps-source "$REPO_ROOT" >/dev/null || rc=$?
  (( rc != 0 )) || return 0
  v="$(rc_verdict "$rc" "$MANIFEST_CONFLICT_EXITS_REF" "generated-JSON conflict regen")"
  [[ "$v" != "conclusive" ]] || return 1
  REGEN_FAULT="${v#inconclusive }"
  return 75
}

SERIALIZE_GATE="${KOVO_SERIALIZE_MAIN_GATE:-}"
if [[ -z "$SERIALIZE_GATE" && "$BASE_REF" == "main" ]]; then SERIALIZE_GATE=1; fi
resolve_merge_lock_path
if [[ "$SERIALIZE_GATE" == "1" ]]; then
  if ! acquire_landing_locks; then
    emit_result "LOCK_TIMEOUT" "false" "$LANDING_LOCK_REASON" \
      "$BASE_SHA" "$BASE_SHA" "$(( $(date +%s) - t0 ))" "false"
    exit 1
  fi
  BASE_SHA="$(read_base_sha || true)"
  if [[ -z "$BASE_SHA" ]] || red_lock_present; then
    status="FAIL"; reason="base ref '${BASE_REF}' not found"
    if [[ -n "$BASE_SHA" ]]; then status="BLOCKED_RED_MAIN"; reason="main is locked red (${LOCK_FILE}: $(red_lock_summary))"; fi
    emit_result "$status" "false" "$reason" "$BASE_SHA" "$BASE_SHA" "$(( $(date +%s) - t0 ))" "false"
    exit 1
  fi
fi

# =============================================================================================
# --train mode
# =============================================================================================
if (( TRAIN == 1 )); then
  STREAM_REF="$(join_csv "${TRAIN_REFS[@]}")"
  TRAIN_MERGED=()
  TRAIN_FAILED=()
  TRAIN_CONFLICT=()
  TRAIN_SKIP_KERNEL=()
  TRAIN_SKIP_MISSING=()
  TRAIN_NOOP=()
  TRAIN_LANDINGS=()
  TRAIN_GATE_RUNS=0
  TRAIN_ABORT_STATUS=""
  TRAIN_ABORT_REASON=""
  CUR_BASE="$BASE_SHA"

  # --- Classification (parallel) -----------------------------------------------------------
  # Each candidate is resolved, checked for "already in base", and run through the authoritative
  # kernel review lane (`check-kernel-review.ts --base <merge-base>`) in its own throw-away
  # worktree at the branch tip. A kernel failure EXCLUDES the branch; it never bypasses the lane.
  CLASSIFY_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-train-classify-XXXXXX")"
  EPHEMERAL_WORKTREES+=("$CLASSIFY_DIR")
  declare -A REF_SHA=()
  CLASSIFY_PIDS=()
  CLASSIFY_IDX=()
  idx=0
  for ref in "${TRAIN_REFS[@]}"; do
    idx=$(( idx + 1 ))
    sha="$(git -C "$REPO_ROOT" rev-parse --verify "${ref}^{commit}" 2>/dev/null || true)"
    if [[ -z "$sha" ]]; then
      TRAIN_SKIP_MISSING+=("$ref")
      echo "TRAIN_SKIP_MISSING ${ref}" >&2
      continue
    fi
    REF_SHA[$ref]="$sha"
    if git -C "$REPO_ROOT" merge-base --is-ancestor "$sha" "$BASE_SHA" 2>/dev/null; then
      TRAIN_NOOP+=("$ref")
      echo "TRAIN_SKIP_NOOP ${ref} (already in ${BASE_REF})" >&2
      continue
    fi
    uu_rc=0
    uu_out="$(unlanded_upstream "$ref" "$sha")" || uu_rc=$?
    if (( uu_rc != 0 )); then
      train_check_failed "$uu_rc" "$UNLANDED_UPSTREAM_EXITS_REF" "$ref" "unlanded upstream check (${uu_out})" ": ${uu_out}" || true
      TRAIN_FAILED+=("$ref")
      continue
    fi
    if [[ "$SKIP_KERNEL_REVIEW" == "1" ]]; then
      echo "ok" >"$CLASSIFY_DIR/$idx.verdict"
      CLASSIFY_IDX+=("$idx:$ref")
      continue
    fi
    (
      set +e
      wt="$CLASSIFY_DIR/wt-$idx"
      mb="$(git -C "$REPO_ROOT" merge-base "$BASE_SHA" "$sha" 2>/dev/null)"
      if [[ -z "$mb" ]]; then echo "kernel:no-merge-base" >"$CLASSIFY_DIR/$idx.verdict"; exit 0; fi
      if ! git -C "$REPO_ROOT" worktree add --quiet --detach "$wt" "$sha" >/dev/null 2>&1; then
        echo "kernel:worktree-failed" >"$CLASSIFY_DIR/$idx.verdict"; exit 0
      fi
      link_node_modules "$wt"
      JSON_OUT=1 run_kernel_review "$wt" "$mb" >"$CLASSIFY_DIR/$idx.log" 2>&1
      rc=$?
      if (( rc == 0 )); then
        echo "ok" >"$CLASSIFY_DIR/$idx.verdict"
      elif v="$(rc_verdict "$rc" "$KERNEL_REVIEW_EXITS_REF" "kernel review lane")" && [[ "$v" == "conclusive" ]]; then
        echo "kernel:rc=$rc" >"$CLASSIFY_DIR/$idx.verdict"
      else
        echo "kernel:no-verdict (${v#inconclusive })" >"$CLASSIFY_DIR/$idx.verdict"
      fi
      git -C "$REPO_ROOT" worktree remove --force "$wt" >/dev/null 2>&1 || rm -rf "$wt"
    ) &
    CLASSIFY_PIDS+=("$!")
    CLASSIFY_IDX+=("$idx:$ref")
  done
  for pid in "${CLASSIFY_PIDS[@]}"; do
    wait "$pid" || true
  done
  git -C "$REPO_ROOT" worktree prune >/dev/null 2>&1 || true

  CANDIDATES=()
  for entry in "${CLASSIFY_IDX[@]}"; do
    i="${entry%%:*}"
    ref="${entry#*:}"
    verdict="$(cat "$CLASSIFY_DIR/$i.verdict" 2>/dev/null || echo 'kernel:no-verdict')"
    if [[ "$verdict" == "ok" ]]; then
      CANDIDATES+=("$ref")
    else
      TRAIN_SKIP_KERNEL+=("$ref")
      echo "TRAIN_SKIP_KERNEL ${ref} (${verdict}; independent kernel review lane required — merge it alone once reviewed)" >&2
      [[ -f "$CLASSIFY_DIR/$i.log" ]] && tail -5 "$CLASSIFY_DIR/$i.log" >&2
    fi
  done

  TRAIN_N=${#CANDIDATES[@]}
  MAX_DEPTH=1
  _p=1
  while (( _p < TRAIN_N )); do _p=$(( _p * 2 )); MAX_DEPTH=$(( MAX_DEPTH + 1 )); done
  # MAX_DEPTH = ceil(log2 N) + 1

  if (( TRAIN_N > 0 )); then
    acquire_worktree "$CUR_BASE"
  fi

  # build_train_tip <ref>...: reset worktree to CUR_BASE and merge refs in order. Conflicting refs
  # are ejected (TRAIN_CONFLICT) without aborting the rest. Sets BUILT_REFS and BUILT_TIP.
  BUILT_REFS=()
  BUILT_TIP=""
  build_train_tip() {
    local ref pre_sha regen_rc
    BUILT_REFS=()
    BUILT_TIP="$CUR_BASE"
    if ! reset_worktree "$WORKTREE_DIR" "$CUR_BASE"; then
      TRAIN_ABORT_STATUS="FAIL"
      TRAIN_ABORT_REASON="could not reset merge worktree ${WORKTREE_DIR} to ${CUR_BASE:0:8}"
      return 1
    fi
    merge_args_base
    for ref in "$@"; do
      if git -C "$WORKTREE_DIR" merge-base --is-ancestor "${REF_SHA[$ref]}" HEAD 2>/dev/null; then
        BUILT_REFS+=("$ref")
        continue
      fi
      pre_sha="$(git -C "$WORKTREE_DIR" rev-parse HEAD)"
      regen_rc=0
      git -C "$WORKTREE_DIR" "${MERGE_ARGS[@]}" "${REF_SHA[$ref]}" -m "Merge ${ref} (merge train)" >/dev/null 2>&1 \
        || manifest_conflict_regen "$pre_sha" "$ref" || regen_rc=$?
      if (( regen_rc == 0 )); then
        BUILT_REFS+=("$ref")
      else
        git -C "$WORKTREE_DIR" merge --abort >/dev/null 2>&1 || git -C "$WORKTREE_DIR" reset --hard -q HEAD >/dev/null 2>&1 || true
        if (( regen_rc == 75 )); then
          # No verdict on the branch: abort the train as GATE_UNAVAILABLE (exit 75, retried), never eject it.
          TRAIN_ABORT_STATUS="GATE_UNAVAILABLE"
          TRAIN_ABORT_REASON="GATE_UNAVAILABLE: generated-JSON conflict regen named no verdict for ${ref} (${REGEN_FAULT})"
          echo "TRAIN_GATE UNAVAILABLE [${ref}] (${TRAIN_ABORT_REASON})" >&2
          return 1
        fi
        TRAIN_CONFLICT+=("$ref")
        echo "TRAIN_EJECT_CONFLICT ${ref}" >&2
      fi
    done
    BUILT_TIP="$(git -C "$WORKTREE_DIR" rev-parse HEAD)"
    return 0
  }

  # verify_tip: worker-gate on the merged tree + kernel review lane over CUR_BASE..tip (exactly the
  # single-branch invariants). Returns 0 on PASS.
  verify_tip() {
    local label="$1" build_rc=0 gate_target="" rg_rc=0 ran_remote=0 check_rc=0
    # Private content fails the subset like a failed gate, before one runs for it: bisected, and the branch is ejected.
    if (( DRY_RUN == 0 )) && ! check_push "$BUILT_TIP"; then
      echo "TRAIN_CHECK_PUSH ${FF_STATUS} [${label}] (${FF_REASON})" >&2
      [[ "$FF_STATUS" == "PRIVATE_CONTENT" ]] || { TRAIN_ABORT_STATUS="$FF_STATUS"; TRAIN_ABORT_REASON="$FF_REASON"; }
      return 1
    fi
    TRAIN_GATE_RUNS=$(( TRAIN_GATE_RUNS + 1 ))
    gate_log_begin
    resolve_local_gate_state
    gate_target="$(resolve_remote_gate_host)"
    if [[ "$gate_target" != "local" ]]; then
      echo "== merge-train: gate #${TRAIN_GATE_RUNS} on remote host ${gate_target} (${BASE_REF}@${CUR_BASE:0:8} + [${label}] -> ${BUILT_TIP:0:8})" >&2
      JSON_OUT=1 run_remote_gate_or_sibling "$gate_target" "$CUR_BASE" "$BUILT_TIP" "$label" || rg_rc=$?
      gate_target="$REMOTE_GATE_HOST"
      if (( rg_rc == 0 )); then
        ran_remote=1
      elif (( rg_rc == 75 )); then
        echo "merge-stream: notice — remote gate on '${gate_target}' unreachable; ${LOCAL_GATE_FALLBACK}" >&2
      else
        release_merge_gate_lease
        train_check_failed "$rg_rc" "$WORKER_GATE_EXITS_REF" "$label" "remote gate on '${gate_target}'" \
          " (remote gate on '${gate_target}' exited ${rg_rc})"
        return 1
      fi
    fi
    if (( ran_remote == 0 && LOCAL_GATE_DISABLED == 1 )); then
      TRAIN_ABORT_STATUS="GATE_UNAVAILABLE"
      TRAIN_ABORT_REASON="GATE_UNAVAILABLE: ${LOCAL_GATE_WHY} and no remote gate ran for [${label}] (last target '${gate_target}')"
      echo "TRAIN_GATE UNAVAILABLE [${label}] (${TRAIN_ABORT_REASON})" >&2
      release_merge_gate_lease
      return 1
    fi
    if (( ran_remote == 0 )); then
      start_merge_gate_heartbeat
      echo "== merge-train: gate #${TRAIN_GATE_RUNS} on ${BASE_REF}@${CUR_BASE:0:8} + [${label}] -> ${BUILT_TIP:0:8}" >&2
      set +e
      prepare_build "$CUR_BASE" "$BUILT_TIP" 1
      build_rc=$?
      set -e
      if (( build_rc != 0 )); then
        release_merge_gate_lease
        train_check_failed "$build_rc" "$NPM_BUILD_EXITS_REF" "$label" "pre-gate npm run build" " (pre-gate npm run build exited ${build_rc})"
        return 1
      fi
      JSON_OUT=1 run_gate "$CUR_BASE" || check_rc=$?
      if (( check_rc != 0 )); then
        release_merge_gate_lease
        train_check_failed "$check_rc" "$WORKER_GATE_EXITS_REF" "$label" "merged-tree gate" ""
        return 1
      fi
      stamp_gate_build "$BUILT_TIP"
    fi
    release_merge_gate_lease
    run_docker_fidelity "$WORKTREE_DIR" "$CUR_BASE" "$BUILT_TIP" landing || check_rc=$?
    if (( check_rc != 0 )); then
      train_check_failed "$check_rc" "$NODE_TEST_EXITS_REF" "$label" "docker boundary fidelity on merged range" \
        " (docker boundary fidelity on merged range)"
      return 1
    fi
    if [[ "$SKIP_KERNEL_REVIEW" != "1" ]]; then
      JSON_OUT=1 run_kernel_review "$WORKTREE_DIR" "$CUR_BASE" || check_rc=$?
      if (( check_rc != 0 )); then
        train_check_failed "$check_rc" "$KERNEL_REVIEW_EXITS_REF" "$label" "kernel review lane on merged range" \
          " (kernel review lane on merged range)"
        return 1
      fi
    fi
    if ! sweep_mark_gate_pass "$CUR_BASE" "$BUILT_TIP"; then
      TRAIN_ABORT_STATUS="GATE_UNAVAILABLE"
      TRAIN_ABORT_REASON="GATE_UNAVAILABLE: scoped gate PASS for [${label}] without its post-merge sweep mark"
      echo "TRAIN_GATE UNAVAILABLE [${label}] (${TRAIN_ABORT_REASON})" >&2
      return 1
    fi
    echo "TRAIN_GATE PASS [${label}]" >&2
    return 0
  }

  # land_tip <refs...>: stamp + fast-forward (skipped under --dry-run), advance CUR_BASE.
  land_tip() {
    local label
    label="$(join_csv "$@")"
    if (( DRY_RUN == 0 )); then
      # Speculative trains take the shared lock here. Serialized trains already hold it.
      if ! acquire_landing_locks; then
        TRAIN_ABORT_STATUS="LOCK_TIMEOUT"
        TRAIN_ABORT_REASON="${LANDING_LOCK_REASON}; '${BASE_REF}' left at ${CUR_BASE:0:8}"
        return 1
      fi
      if red_lock_present; then
        release_merge_lock
        TRAIN_ABORT_STATUS="BLOCKED_RED_MAIN"
        TRAIN_ABORT_REASON="main became locked red while the train gated (${LOCK_FILE}: $(red_lock_summary)); '${BASE_REF}' left at ${CUR_BASE:0:8}"
        return 1
      fi
      # JSON_OUT=1 keeps `git merge --ff-only` chatter off stdout (train stdout = summary only).
      # fast_forward_base stamps refs/notes/merge-gate under the ref-update lock before the CAS update.
      if ! JSON_OUT=1 fast_forward_base "$CUR_BASE" "$BUILT_TIP" "train [${label}]"; then
        release_merge_lock
        TRAIN_ABORT_STATUS="$FF_STATUS"
        TRAIN_ABORT_REASON="$FF_REASON"
        return 1
      fi
      [[ "$SERIALIZE_GATE" == "1" ]] || release_merge_lock
      sweep_schedule_landed "$BUILT_TIP"
      refresh_tsc_seed
    fi
    echo "TRAIN_LANDED ${BUILT_TIP} [${label}]" >&2
    TRAIN_LANDINGS+=("$BUILT_TIP")
    TRAIN_MERGED+=("$@")
    CUR_BASE="$BUILT_TIP"
    return 0
  }

  # train_process <depth> <refs...>: land the maximal green subset of refs. Every subset is gated
  # before it is landed or ejected; no branch is ever ejected on an inferred (untested) failure.
  train_process() {
    local depth="$1"; shift
    local refs=("$@") built mid first second r
    (( ${#refs[@]} == 0 )) && return 0
    [[ -n "$TRAIN_ABORT_STATUS" ]] && return 0

    build_train_tip "${refs[@]}" || return 0
    built=("${BUILT_REFS[@]}")
    (( ${#built[@]} == 0 )) && return 0
    if [[ "$BUILT_TIP" == "$CUR_BASE" ]]; then
      TRAIN_NOOP+=("${built[@]}")
      return 0
    fi
    if verify_tip "$(join_csv "${built[@]}")"; then
      land_tip "${built[@]}" || return 0
      return 0
    fi
    [[ -n "$TRAIN_ABORT_STATUS" ]] && return 0 # no verdict (GATE_UNAVAILABLE): never eject or bisect on it
    if (( ${#built[@]} == 1 )); then
      TRAIN_FAILED+=("${built[0]}")
      note_gate_verdict "${built[0]}" "${REF_SHA[${built[0]}]}" FAIL
      echo "TRAIN_EJECT_FAILED ${built[0]}" >&2
      return 0
    fi

    if (( depth >= MAX_DEPTH )); then
      for r in "${built[@]}"; do
        TRAIN_FAILED+=("$r")
        echo "TRAIN_EJECT_FAILED ${r} (bisection depth ${MAX_DEPTH} exhausted)" >&2
      done
      return 0
    fi

    mid=$(( (${#built[@]} + 1) / 2 ))
    first=("${built[@]:0:mid}")
    second=("${built[@]:mid}")
    echo "== merge-train: bisecting (depth $(( depth + 1 ))/${MAX_DEPTH}) [$(join_csv "${first[@]}")] | [$(join_csv "${second[@]}")]" >&2
    train_process $(( depth + 1 )) "${first[@]}"
    [[ -n "$TRAIN_ABORT_STATUS" ]] && return 0
    # Always gate the second half, even when every ref of the first half landed (CUR_BASE + second
    # half then reproduces the failing tree): the failing run may have been a transient flake, and
    # inferring "second half must be bad" would eject an innocent branch without ever testing it.
    train_process $(( depth + 1 )) "${second[@]}"
  }

  if (( TRAIN_N > 0 )); then
    echo "== merge-train: ${TRAIN_N} candidate(s) onto ${BASE_REF}@${BASE_SHA:0:8} in ${WORKTREE_DIR} (max bisection depth ${MAX_DEPTH})" >&2
    train_process 0 "${CANDIDATES[@]}"
  fi

  LOCK_CLEARED="false"
  if [[ -z "$TRAIN_ABORT_STATUS" && "${KOVO_DEFER_RED_LOCK_CLEAR:-0}" != "1" ]] \
    && (( CLEAR_RED_LOCK == 1 && DRY_RUN == 0 && ${#TRAIN_LANDINGS[@]} > 0 )) && red_lock_clear_waived; then
    LOCK_CLEARED="true"
  fi
  release_merge_lock
  if (( DRY_RUN == 0 && ${#TRAIN_LANDINGS[@]} > 0 )); then
    sync_priorities
    sync_remote_main "$CUR_BASE"
    post_landing_hooks
  fi

  not_landed=$(( ${#TRAIN_FAILED[@]} + ${#TRAIN_CONFLICT[@]} + ${#TRAIN_SKIP_KERNEL[@]} + ${#TRAIN_SKIP_MISSING[@]} ))
  if [[ -n "$TRAIN_ABORT_STATUS" ]]; then
    train_status="TRAIN_ABORTED"
    train_ok=false
    train_rc=1
    [[ ! "$TRAIN_ABORT_STATUS" =~ ^(GATE_UNAVAILABLE|PRIVATE_UNCHECKED)$ ]] || train_rc=75 # no verdict: retriable, never a failure
  elif (( not_landed == 0 )); then
    train_status="$([[ $DRY_RUN -eq 1 ]] && echo TRAIN_PASS_DRY_RUN || echo TRAIN_PASS)"
    train_ok=true
    train_rc=0
  elif (( ${#TRAIN_MERGED[@]} > 0 )); then
    train_status="TRAIN_PARTIAL"
    train_ok=false
    train_rc=1
  else
    train_status="TRAIN_FAILED"
    train_ok=false
    train_rc=1
  fi
  elapsed=$(( $(date +%s) - t0 ))
  summary="TRAIN_MERGED=$(join_csv "${TRAIN_MERGED[@]}") TRAIN_FAILED=$(join_csv "${TRAIN_FAILED[@]}") TRAIN_CONFLICT=$(join_csv "${TRAIN_CONFLICT[@]}") TRAIN_SKIP_KERNEL=$(join_csv "${TRAIN_SKIP_KERNEL[@]}")"
  if (( ${#TRAIN_SKIP_MISSING[@]} > 0 )); then
    summary+=" TRAIN_SKIP_MISSING=$(join_csv "${TRAIN_SKIP_MISSING[@]}")"
  fi
  if (( JSON_OUT == 1 )); then
    echo "$summary" >&"$ERR_FD"
    printf '{"ok":%s,"status":"%s","base":"%s","train":%s,"merged":%s,"failed":%s,"conflict":%s,"skippedKernel":%s,"skippedMissing":%s,"noop":%s,"landings":%s,"gateRuns":%s,"oldSha":"%s","newSha":"%s","dryRun":%s,"redLockFile":"%s","redLockCleared":%s,"elapsedSeconds":%s,"reason":"%s"}\n' \
      "$train_ok" "$train_status" "$(json_escape "$BASE_REF")" \
      "$(json_str_array "${TRAIN_REFS[@]}")" \
      "$(json_str_array "${TRAIN_MERGED[@]}")" \
      "$(json_str_array "${TRAIN_FAILED[@]}")" \
      "$(json_str_array "${TRAIN_CONFLICT[@]}")" \
      "$(json_str_array "${TRAIN_SKIP_KERNEL[@]}")" \
      "$(json_str_array "${TRAIN_SKIP_MISSING[@]}")" \
      "$(json_str_array "${TRAIN_NOOP[@]}")" \
      "$(json_str_array "${TRAIN_LANDINGS[@]}")" \
      "$TRAIN_GATE_RUNS" "$BASE_SHA" "$CUR_BASE" \
      "$([[ $DRY_RUN -eq 1 ]] && echo true || echo false)" \
      "$(json_escape "$LOCK_FILE")" "$LOCK_CLEARED" "$elapsed" \
      "$(json_escape "${TRAIN_ABORT_REASON:-$summary}")" >&"$OUT_FD"
  fi
  train_line="$(printf 'merge-stream: %s (base=%s %s..%s, gate-runs=%s, elapsed=%ss%s%s%s%s)' \
    "$train_status" "$BASE_REF" "${BASE_SHA:0:8}" "${CUR_BASE:0:8}" "$TRAIN_GATE_RUNS" "$elapsed" \
    "$([[ "$LOCK_CLEARED" == "true" ]] && echo ', red-lock=cleared' || echo '')" "${HOOK_NOTES// /, }" \
    "${TRAIN_ABORT_REASON:+, reason=${TRAIN_ABORT_REASON}}" "$(log_suffix)")"
  if (( JSON_OUT == 0 )); then printf '%s\n%s\n' "$summary" "$train_line" >&"$OUT_FD"; fi
  if (( train_rc != 0 )) && [[ -n "$MERGE_LOG" ]]; then failure_digest >&"$ERR_FD"; fi
  log_status_line "$train_line"
  exit "$train_rc"
fi

# =============================================================================================
# Single-branch mode
# =============================================================================================
acquire_worktree "$BASE_SHA"

# 3. Merge candidate branch/commit onto BASE_SHA inside the merge worktree.
MERGED_SHA="$BASE_SHA"
[[ -z "$STREAM_REF" ]] || read_stream_head # a repair may have been pushed while this run waited for the merge lock
if [[ -n "$STREAM_REF" && "$STREAM_SHA" != "$BASE_SHA" ]]; then
  uu_rc=0
  uu_out="$(unlanded_upstream "$STREAM_REF" "$STREAM_SHA")" || uu_rc=$?
  if (( uu_rc != 0 )); then
    fail_check "$uu_rc" "$UNLANDED_UPSTREAM_EXITS_REF" "UNLANDED_UPSTREAM" "unlanded upstream check (${uu_out})"
  fi
  if git -C "$WORKTREE_DIR" merge-base --is-ancestor "$STREAM_SHA" "$BASE_SHA" 2>/dev/null; then
    MERGED_SHA="$BASE_SHA"
  else
    merge_args_base
    merge_stream=("${MERGE_ARGS[@]}" -m "Merge branch '${STREAM_REF}' into HEAD" "$STREAM_SHA") # exactly what is judged
    merge_ok=1
    if [[ "$JSON_OUT" -eq 1 ]]; then
      git -C "$WORKTREE_DIR" "${merge_stream[@]}" >/dev/null 2>&1 || merge_ok=0
    else
      git -C "$WORKTREE_DIR" "${merge_stream[@]}" || merge_ok=0
    fi
    regen_rc=0
    (( merge_ok == 1 )) || manifest_conflict_regen "$BASE_SHA" "$STREAM_REF" || regen_rc=$?
    (( merge_ok == 1 || regen_rc != 0 )) || merge_ok=1
    if (( merge_ok == 0 )); then
      git -C "$WORKTREE_DIR" merge --abort >/dev/null 2>&1 || true
      elapsed=$(( $(date +%s) - t0 ))
      if (( regen_rc == 75 )); then
        emit_result "GATE_UNAVAILABLE" "false" \
          "generated-JSON conflict regen for '${STREAM_REF}' named no verdict (${REGEN_FAULT}); ${BASE_REF} untouched at ${BASE_SHA:0:8}" \
          "$BASE_SHA" "$BASE_SHA" "$elapsed" "false"
        exit 75
      fi
      emit_result "CONFLICT" "false" "merge conflict merging '${STREAM_REF}' onto '${BASE_REF}'; base untouched" "$BASE_SHA" "$BASE_SHA" "$elapsed" "false"
      exit 1
    fi
    MERGED_SHA="$(git -C "$WORKTREE_DIR" rev-parse HEAD)"
  fi
fi

# 3b-4. Run the fast gate on the MERGED TREE (remote host via pool-scheduler when selected,
#       with auto-fallback to local if SSH is unreachable; fail-closed on non-zero gate exit). `local` parked in the
#       registry, or no node_modules here: no local fallback; GATE_UNAVAILABLE (exit 75, retried) when no remote gate ran.
resolve_local_gate_state
gate_log_begin
gate_target="$(resolve_remote_gate_host)"
gate_rc=0
gate_ran_remote=0
if [[ "$gate_target" != "local" ]]; then
  if (( JSON_OUT == 0 )); then
    printf '== merge-stream: running fast gate on remote host %s (%s + %s -> %s)\n' \
      "$gate_target" "$BASE_REF" "${STREAM_REF:-$BASE_REF}" "${MERGED_SHA:0:8}"
  fi
  run_remote_gate_or_sibling "$gate_target" "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}" || gate_rc=$?
  gate_target="$REMOTE_GATE_HOST"
  if (( gate_rc == 0 )); then
    gate_ran_remote=1
    early_layer1_start "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}"
  elif (( gate_rc == 75 )); then
    echo "merge-stream: notice — remote gate on '${gate_target}' unreachable; ${LOCAL_GATE_FALLBACK}" >&2
    gate_rc=0
  else
    fail_check "$gate_rc" "$WORKER_GATE_EXITS_REF" "GATE_FAILED" "remote merged-tree gate on '${gate_target}'"
  fi
fi

if (( gate_ran_remote == 0 && LOCAL_GATE_DISABLED == 1 )); then
  release_merge_gate_lease
  emit_result "GATE_UNAVAILABLE" "false" \
    "${LOCAL_GATE_WHY} and no remote gate ran (last target '${gate_target}'); '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" \
    "$BASE_SHA" "$MERGED_SHA" "$(( $(date +%s) - t0 ))" "false"
  exit 75
fi

if (( gate_ran_remote == 0 )); then
  start_merge_gate_heartbeat
  # 3b. Prepare build/ before worker-gate.sh.
  build_rc=0
  set +e
  # The parallel Layer-1 flip gate also consumes build/: only a gate-only merge defers the build to worker-gate.
  defer_build=1
  early_layer1_wanted "$WORKTREE_DIR" "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}" && defer_build=0
  prepare_build "$BASE_SHA" "$MERGED_SHA" "$defer_build"
  build_rc=$?
  set -e
  if (( build_rc != 0 )); then
    fail_check "$build_rc" "$NPM_BUILD_EXITS_REF" "GATE_FAILED" "pre-gate npm run build"
  fi

  # 4. Run the fast gate on the MERGED TREE (never skipped for tests/docs-only branches); an engine/budgets
  #    integration promotion runs the Layer-1 flip gate alongside it (scripts/lib/merge-early-layer1.sh).
  early_layer1_start "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}"
  if (( JSON_OUT == 0 )); then
    printf '== merge-stream: running fast gate on merged tree (%s + %s -> %s)\n' \
      "$BASE_REF" "${STREAM_REF:-$BASE_REF}" "${MERGED_SHA:0:8}"
  fi
  gate_rc=0
  run_gate "$BASE_SHA" || gate_rc=$?

  if (( gate_rc != 0 )); then
    fail_check "$gate_rc" "$WORKER_GATE_EXITS_REF" "GATE_FAILED" "merged-tree gate"
  fi
  stamp_gate_build "$MERGED_SHA"
fi

# Gate finished: free the merge-gate placement lease now (EXIT trap covers the early-exit paths).
release_merge_gate_lease

# 4.2 Early parallel Layer-1 flip gate verdict (integration promotions touching engine/budgets only).
l1_rc=0
early_layer1_collect || l1_rc=$?
if (( l1_rc != 0 )); then
  elapsed=$(( $(date +%s) - t0 ))
  # merge-early-layer1.sh owns the verdict class: a pool outage with no verdict is GATE_UNAVAILABLE, never blame.
  emit_result "$EARLY_L1_STATUS" "false" "${EARLY_L1_REASON}; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" \
    "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit "$l1_rc"
fi

# 4.4 Docker boundary fidelity lane (boundary diffs only; fail-closed on a Docker host, notice-only without Docker).
df_rc=0
run_docker_fidelity "$WORKTREE_DIR" "$BASE_SHA" "$MERGED_SHA" landing || df_rc=$?
if (( df_rc != 0 )); then
  fail_check "$df_rc" "$NODE_TEST_EXITS_REF" "GATE_FAILED" \
    "docker landing suites (${DOCKER_FAILED_SUITES[*]:-none ran})"
fi

# 4.5 Independent kernel review lane check (R3-05).
#     Fast no-op (<50ms) on non-kernel streams; blocks unreviewed confirmation-kernel diffs
#     unless --skip-kernel-review is explicitly passed (unit tests only).
if [[ "$SKIP_KERNEL_REVIEW" != "1" && "$MERGED_SHA" != "$BASE_SHA" ]]; then
  kr_rc=0
  run_kernel_review "$WORKTREE_DIR" "$BASE_SHA" || kr_rc=$?
  if (( kr_rc != 0 )); then
    fail_check "$kr_rc" "$KERNEL_REVIEW_EXITS_REF" "KERNEL_REVIEW_FAILED" "independent kernel review lane check"
  fi
fi

# 5. Dry-run returns PASS without advancing BASE_REF or clearing the lock.
if (( DRY_RUN == 1 )); then
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "PASS_DRY_RUN" "true" "merged tree passed gate (dry-run; base not updated)" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit 0
fi

# 5.1 A scoped gate PASS owes the post-merge full sweep: mark the tip (lib/merge-stream-sweep.sh); unmarkable = no PASS.
if ! sweep_mark_gate_pass "$BASE_SHA" "$MERGED_SHA"; then
  emit_result "GATE_UNAVAILABLE" "false" \
    "scoped gate PASS without its post-merge sweep mark; '${BASE_REF}' left untouched at ${BASE_SHA:0:8}" \
    "$BASE_SHA" "$MERGED_SHA" "$(( $(date +%s) - t0 ))" "false"
  exit 75
fi

# 5.2 Speculative gates acquire the merge lock after PASS. The ref update checks the gated base.
if [[ "$MERGED_SHA" != "$BASE_SHA" ]] && ! acquire_landing_locks; then
  emit_result "LOCK_TIMEOUT" "false" "$LANDING_LOCK_REASON" \
    "$BASE_SHA" "$MERGED_SHA" "$(( $(date +%s) - t0 ))" "false"
  exit 1
fi

# 5.3 An external CI check can lock main red while the gate runs. Re-check before landing.
if red_lock_present; then
  release_merge_lock
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "BLOCKED_RED_MAIN" "false" "main became locked red while the gate ran (${LOCK_FILE}: $(red_lock_summary)); fix base and re-run with --clear-red-lock" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  exit 1
fi

# 5.5 + 6. Fast-forward BASE_REF ONLY on PASS (CAS check against concurrent base movement). The
#     refs/notes/merge-gate stamp (.githooks/reference-transaction verifies it) is written inside
#     fast_forward_base_locked, after the CAS check and before the ref update.
if ! fast_forward_base "$BASE_SHA" "$MERGED_SHA" "${STREAM_REF:-$BASE_REF}"; then
  retry_on_base_moved
  elapsed=$(( $(date +%s) - t0 ))
  emit_result "$FF_STATUS" "false" "$FF_REASON" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "false"
  [[ "$FF_STATUS" != "PRIVATE_UNCHECKED" ]] || exit 75
  exit 1
fi

# 7. Clear red-main lock ONLY after verifying green (KOVO_DEFER_RED_LOCK_CLEAR=1, e.g. ci-auto-heal: the waived lock
#    stays for the gate that stamped it).
LOCK_CLEARED="false"
if (( CLEAR_RED_LOCK == 1 )) && [[ "${KOVO_DEFER_RED_LOCK_CLEAR:-0}" != "1" ]] && red_lock_clear_waived; then
  LOCK_CLEARED="true"
fi
release_merge_lock
[[ "$MERGED_SHA" == "$BASE_SHA" ]] || sweep_schedule_landed "$MERGED_SHA"
refresh_tsc_seed

# 8. Refresh the live status block of priorities.md (best-effort, never fails the merge), then
#    fire-and-forget the incremental remote-pool sync of the new base (only when it actually moved).
sync_priorities
[[ "$MERGED_SHA" != "$BASE_SHA" ]] && sync_remote_main "$MERGED_SHA"
[[ "$MERGED_SHA" != "$BASE_SHA" ]] && post_landing_hooks

elapsed=$(( $(date +%s) - t0 ))
emit_result "PASS" "true" "merged tree passed gate and fast-forwarded ${BASE_REF}" "$BASE_SHA" "$MERGED_SHA" "$elapsed" "$LOCK_CLEARED"
exit 0
