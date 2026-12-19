# shellcheck shell=bash
# Gate shard roles, sourced by scripts/worker-gate.sh whenever --shard is given. One table decides what a gate
# process runs, so every check runs exactly once per sharded gate and no test-shard process holds cores for a
# typecheck it never starts:
#
#   spec / flags                  role    checks (static ratchets, tsc, strict-scope, unwired, prod-deps)  fast suites
#   --shard 0/K                   checks  yes                                                               none
#   --shard k/K --shard-role tests tests  no (the gate's 0/K check shard owns them)                        shard k's
#   --shard 1/K                   lead    yes (no check shard in this gate)                                 shard 1's
#   --shard k/K (k > 1)           tests   no (shard 1 owns them)                                            shard k's
#
# An unsharded gate never sources this file: it is the `solo` role (checks + tests) set inline by worker-gate.sh.
# A sharded gate either carries one 0/K check shard (every k >= 1 shard then passes --shard-role tests) or none
# (shard 1 is the lead); the coordinator picks one layout per gate.

# gate_role_resolve <k/K spec> <--shard-role value or ''>: sets SHARD_K, GATE_ROLE, GATE_RUNS_CHECKS, GATE_RUNS_TESTS
# and GATE_ROLE_SKIP_WHY (the phase-summary reason for whatever this role does not run). Returns 2 on a bad combo.
gate_role_resolve() {
  local spec="$1" role="$2"
  if ! [[ "$spec" =~ ^(0|[1-9][0-9]*)/([1-9][0-9]*)$ ]] || (( BASH_REMATCH[1] > BASH_REMATCH[2] )); then
    echo "worker-gate: --shard needs <k>/<n> (0 <= k <= n; 0 = check-only shard) and no --preflight/--full/slice" >&2
    return 2
  fi
  SHARD_K="${BASH_REMATCH[1]}"
  case "$role" in
    '') if (( SHARD_K == 0 )); then GATE_ROLE=checks; elif (( SHARD_K == 1 )); then GATE_ROLE=lead
        else GATE_ROLE=tests; fi;;
    tests) (( SHARD_K >= 1 )) || { echo "worker-gate: --shard-role tests needs --shard k/n with k >= 1" >&2; return 2; }
      GATE_ROLE=tests;;
    *) echo "worker-gate: --shard-role supports only 'tests' (the check-only role is --shard 0/<n>)" >&2; return 2;;
  esac
  case "$GATE_ROLE" in
    checks) GATE_RUNS_CHECKS=1; GATE_RUNS_TESTS=0; GATE_ROLE_SKIP_WHY="check-only gate shard: fast suites run on shards 1..K";;
    lead) GATE_RUNS_CHECKS=1; GATE_RUNS_TESTS=1; GATE_ROLE_SKIP_WHY="";;
    tests) GATE_RUNS_CHECKS=0; GATE_RUNS_TESTS=1
      if [[ -n "$role" ]]; then GATE_ROLE_SKIP_WHY="owned by the check-only gate shard 0"
      else GATE_ROLE_SKIP_WHY="owned by gate shard 1"; fi;;
  esac
}

# The one-line role banner (`worker-gate shard: <k/K> ...`; remote-sharded-gate.mjs keys on its prefix).
gate_role_banner() {
  case "$GATE_ROLE" in
    checks) echo "worker-gate shard: ${GATE_SHARD} role=checks (static/tsc/strict-scope/unwired/prod-deps; 0 tests)";;
    lead) echo "worker-gate shard: ${GATE_SHARD} role=lead (static/tsc/unwired run only on shard 1)";;
    tests) echo "worker-gate shard: ${GATE_SHARD} role=tests (checks ${GATE_ROLE_SKIP_WHY})";;
  esac
}
