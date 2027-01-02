#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Kovo Zero-LLM Flight Gate — pre-benchmark sanity gate.
#
# Costs $0.00 of model spend (every suite it touches is a deterministic loopback
# simulator / property fuzzer that never calls a model) and about 16 CPU-minutes.
# Measured 2026-12-30 on a busy 32-core pool node, 87 suites: 2 minutes of wall
# clock with the runner's own sizing, 9 minutes under a coding job's
# KOVO_FAST_TEST_JOBS=4. The suites run through scripts/run-fast-tests.sh, so
# they take the host's shared test slots and wait while merge gates and other
# jobs hold them.
#
# It runs:
#   1. fast static AST boundary checks (WS-20 + egress/loopback allowlists);
#   2. every zero-LLM simulator, state-machine, kernel property-fuzz, and chaos
#      suite discovered under tests/sim, tests/kernel-prop, tests/chaos, and tests/stateful-sim-* —
#      including the REQUIRED default-ON Recall v10 replay suite
#      (tests/sim/recall-default-on-replay.test.ts: all 4 Recall v10 flags UNSET), which
#      the gate refuses to run without so the production default path stays guarded.
#
# Exits non-zero on any failure, and when the runner leaves out a discovered suite.
# Quarantined cases (tests/QUARANTINE.json) count as in the merge gate. Absent or
# empty suites directories are fine (the gate runs cleanly both on an isolated stream and once all streams merge).
# ---------------------------------------------------------------------------
set -euo pipefail

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
# Run every suite under the mise.toml-pinned node (the ONE gate-runner selection; see scripts/run-fast-tests.sh).
# shellcheck source=lib/prefer-mise-node.sh
. scripts/lib/prefer-mise-node.sh || { echo 'sim-gate: FAIL — cannot source scripts/lib/prefer-mise-node.sh' >&2; exit 1; }
prefer_mise_node || { echo 'sim-gate: FAIL — prefer_mise_node failed' >&2; exit 1; }

GATE_START_NS="$(date +%s%N)"
elapsed_tenths() { echo $(( ($(date +%s%N) - GATE_START_NS) / 100000000 )) ; }
print_banner() {
  local status="$1" tenths
  tenths="$(elapsed_tenths)"
  printf 'sim-gate: %s (%d.%01ds, $0.00 LLM)\n' "$status" "$((tenths / 10))" "$((tenths % 10))"
}
RUNNER_LOG=''
trap 'code=$?; [ -z "$RUNNER_LOG" ] || rm -f -- "$RUNNER_LOG"; if [ "$code" -ne 0 ]; then print_banner FAIL >&2; fi' EXIT

echo '==> sim-gate [1/2]: fast static AST / WS-20 boundary checks'
if command -v tsx >/dev/null 2>&1; then
  tsx scripts/check-boundaries-fast.ts
else
  node scripts/check-boundaries-fast.ts
fi

echo '==> sim-gate [2/2]: discovering zero-LLM flight suites (tests/sim, tests/kernel-prop, tests/chaos, tests/stateful-sim-*)'
SIM_TESTS=()
shopt -s nullglob
for candidate in tests/sim/*.test.ts tests/kernel-prop/*.test.ts tests/chaos/*.test.ts tests/stateful-sim-*.test.ts; do
  [ -f "$candidate" ] && SIM_TESTS+=("$candidate")
done
shopt -u nullglob

if [ "${#SIM_TESTS[@]}" -eq 0 ]; then
  echo 'sim-gate: FAIL — no zero-LLM test files discovered under tests/sim, tests/kernel-prop, tests/chaos, or tests/stateful-sim-*.' >&2
  exit 1
fi

# Required suites: fail closed if a rename/delete would silently drop the default-ON Recall v10 guard or the
# Synth-LLM `/v1/responses` SSE property gate (ideal oracle / schema explorer / chaos + liar / ddmin shrinker), or the
# whole-scan deterministic simulation (stop gate, rate limits, clock jumps, clean twin).
REQUIRED_SIM_TESTS=(
  tests/sim/dst-vertical-slice.test.ts
  tests/sim/recall-default-on-replay.test.ts
  tests/sim/synth-llm-ideal-and-schema.test.ts
  tests/sim/synth-llm-property.test.ts
)
for required in "${REQUIRED_SIM_TESTS[@]}"; do
  found=0
  for candidate in "${SIM_TESTS[@]}"; do [ "$candidate" = "$required" ] && found=1 && break; done
  if [ "$found" -ne 1 ]; then
    echo "sim-gate: FAIL — required zero-LLM suite missing: $required (required replay / simulation / Synth-LLM property guard)." >&2
    exit 1
  fi
done

# The recall contract cells run on both lanes (64 virtual seeds and six planted faults; 8 real-socket seeds). A suite
# names its lane in a `@recall-contracts-lane` tag, so a rename keeps it required and a delete fails closed.
for lane in virtual loopback; do
  if ! grep -qE "^ \* @recall-contracts-lane ${lane}\$" "${SIM_TESTS[@]}"; then
    echo "sim-gate: FAIL — no suite covers the ${lane} lane of the recall contracts (tests/sim/recall-contracts.ts)." >&2
    exit 1
  fi
done

printf '==> sim-gate: running %d zero-LLM suite(s) via scripts/run-fast-tests.sh\n' "${#SIM_TESTS[@]}"
RUNNER_LOG="$(mktemp "${TMPDIR:-/tmp}/kovo-sim-gate-XXXXXX")"
bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json "${SIM_TESTS[@]/#/--file=}" | tee "$RUNNER_LOG"

# The runner also passes a run that left out an excluded file or took one from the unit cache. Its GATE_FILE_MS line
# names every file that ran, so after its PASS a suite missing from that line did not run.
RAN_LINE="$(grep '^GATE_FILE_MS ' "$RUNNER_LOG" || true)"
NOT_RUN=()
for candidate in "${SIM_TESTS[@]}"; do [[ "$RAN_LINE" == *"\"$candidate\":"* ]] || NOT_RUN+=("$candidate"); done
if [ "${#NOT_RUN[@]}" -ne 0 ]; then
  echo "sim-gate: FAIL — ${#NOT_RUN[@]} discovered suite(s) did not run to a PASS: ${NOT_RUN[*]}" >&2
  exit 1
fi

print_banner PASS
