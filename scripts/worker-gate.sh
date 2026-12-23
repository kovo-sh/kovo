#!/usr/bin/env bash
# Mandatory pre-handoff behavioral merge gate (`cq-3-merge-gate`).
# Fast (<60s): seeded incremental typecheck, static checks, production-dependency reachability,
# non-quarantined fast unit suites in parallel, and an optional targeted slice.
#
# Path-scoped fast lanes (fail-closed):
#   docs-only: documentation and skill paths run hygiene, format, and review checks.
#   scripts-only: script and test paths run static checks, incremental tsc, and selected suites.
#   tests-only: a scripts-only diff confined to tests/**; additionally skips the strict-scope typecheck job
#     unless a changed file falls under a tsconfig.strict.json / tsconfig.scripts.json include.
#   graph: a non-preflight gate's code diff (src/** etc.; preflight: additive-only parity pin JSON) runs every
#     static/tsc/unwired check but only the fast suites the reverse import graph selects
#     (scripts/lib/gate-graph-select.mts; kernel/unresolved -> full).
#   full: all other diffs, unknown or empty diffs, explicit full requests, and gate shards.
#   The diff includes committed, staged, unstaged, and non-ignored untracked paths.
#
# Usage:
#   scripts/worker-gate.sh [--app <app> --class <class> [--seed N] [--split dev|heldout]]
#   scripts/worker-gate.sh --full        # forces full gate + additionally runs reverify-v5.sh --full
#   scripts/worker-gate.sh --print-plan  # print resolved fast-lane plan JSON and exit 0
#   scripts/worker-gate.sh --print-static-checks [--with-unwired]  # print the static-check spec TSV (+ check-unwired) and exit 0
#   scripts/worker-gate.sh --print-parallelism    # print the resolved CPU/RAM/job/heap plan JSON and exit 0
#   scripts/worker-gate.sh [--preflight] --print-priority  # apply + print the GATE_PRIORITY lane line; exit 0
#   scripts/worker-gate.sh --preflight   # worker pre-handoff mode: every static/AST/size/contract/
#                                        # verdict-flip/unwired check + incremental tsc +
#                                        # the nearest affected fast suites within a ~45s wall-clock budget
#                                        # (scripts/lib/preflight-test-select.ts; KOVO_PREFLIGHT_TEST_BUDGET_MS,
#                                        # KOVO_PREFLIGHT_SKIP_TESTS=1 opts out); NO vite build. Never
#                                        # authoritative: merge-stream.sh always runs the full gate.
#   scripts/worker-gate.sh --preflight --defer-unwired  # (or KOVO_GATE_DEFER_UNWIRED=1) cutover preflight: an
#                                        # unwired-export FAIL is a WARN; ignored on a main base / without --preflight
#   scripts/worker-gate.sh [--preflight] [--defer-unwired] --print-unwired-policy  # print UNWIRED_POLICY; exit 0
#   KOVO_GATE_FULL=1 scripts/worker-gate.sh  # forces full fast gate (disables narrow scoping)
#   KOVO_NO_TSC_CACHE=1  # run a clean typecheck
#   scripts/worker-gate.sh --shard <k>/<n>   # gate shard: fast-test shard k/n (static/tsc/unwired only on k=1)
#     [--shard-role tests]                   # tests only: this gate's checks run on its --shard 0/<n> shard
#   scripts/worker-gate.sh --shard 0/<n>     # check-only shard: static/tsc/strict-scope/unwired/prod-deps, 0 tests
#                                            # (role table: scripts/lib/worker-gate-roles.sh)
#     [--shard-files <csv>]                  # the coordinator's static head for this shard
#     [--shard-files-from <path>]            # the same list, one tests/ path per line (merge train: never argv)
#     [--shard-batches <token>]              # then pull tail batches until END (run-fast-tests --files-stream)
#   (K-node sharded remote gate: merge-batch via scripts/lib/remote-sharded-gate.mts)
#   KOVO_GATE_SKIP_PREBUILD=1 ... --shard <k>/<n> (k>1)  # no vite prebuild: build consumers are routed to shard 1
#   scripts/worker-gate.sh --print-build-consumers <files # print the stdin tests/ files that need build/; exit 0
#
# Fail-fast (full mode): static checks, tsc, and check-unwired run concurrently with the fast
# suites, each in its own process group. The instant any of them fails, the fast-suite process
# group is killed; sibling static checks get KOVO_GATE_FAILFAST_GRACE_S (default 8s) to finish so
# every static failure is printed, then any still-running check is killed and reported ABORTED.
#
# Resource-aware parallelism (`--print-parallelism` dumps the resolved plan JSON and exits 0): every
# phase above still runs concurrently. On low-CPU hosts (`nproc <= 4`) or under `CI=true|1`, the fast
# suites default to clamp(cpus - max(1, cpus/4), 2, 24) jobs (and <= 1 job per ~1.5 GiB RAM) unless
# KOVO_FAST_TEST_JOBS is set, so tsc + static checks + the suites never starve 2-vCPU runners; the interactive
# workstation (KOVO_POOL_REMOTE != 1) caps them at <= 6 (interactive-local-cap). The typecheck gets a V8 heap of
# clamp(60% RAM, 4096, 8192) MB unless NODE_OPTIONS already sets --max-old-space-size: a default ~2 GB
# heap OOM-crashes tsc on this repo, which looked like a type error. Overrides: KOVO_GATE_CPUS,
# KOVO_GATE_MEM_MB, KOVO_TSC_HEAP_MB.
#
# Phase report: every phase (each static check, typecheck, unwired, prod-deps, fast suites, slice, full
# gate) gets a row in the final `== phase summary` table (status + wall-clock seconds). On failure the
# gate prints `worker-gate: FAILED_PHASES=<label>; ...` (real FAIL phases only), then `ABORTED_PHASES=` (fail-fast
# victims) and `INFRA_PHASES=` (KILLED / INFRA) lines when non-empty, plus the last lines of each FAIL / KILLED / INFRA
# phase's log right before the final `worker-gate: PASS|FAIL (Ns)` line.
#
# Gate slice: outside CI (and not --preflight/--print-*), the gate re-execs ONCE inside a systemd user scope in
# `kovo-gates.slice` (node-role caps from scripts/lib/worker-memcap.mjs; sentinel KOVO_GATE_SLICED=1 opts out).
# The scope carries the priority lane's CPUWeight / IOWeight (scripts/lib/gate-priority-lane.sh, one attested
# `GATE_PRIORITY_CGROUP ...` line). No usable `systemd-run --user` -> one
# `GATE_PRIORITY_CGROUP_UNAVAILABLE lane=<lane> reason=gate-slice:<reason>; running unsliced` stderr line.
#
# A branch must not be handed off unless this exits 0.
set -uo pipefail

# Scratch (GATE_LOG_DIR, tsx /tmp/tsx-*, test mkdtemp dirs) lives on $HOME, never the inode-capped /tmp
# tmpfs (parallel worktree/test runs exhausted its 1M inodes -> ENOSPC). Mirrors scripts/lib/kovo-tmpdir.mjs.
KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"
mkdir -p "$KOVO_TMPDIR" || { echo "worker-gate: cannot create KOVO_TMPDIR=$KOVO_TMPDIR" >&2; exit 2; }
TMPDIR="$KOVO_TMPDIR"
export KOVO_TMPDIR TMPDIR
# One V8 bytecode cache for tsc, the static lanes, and every gate child (warm across stable gate-slot paths).
export NODE_COMPILE_CACHE="${NODE_COMPILE_CACHE:-$HOME/.cache/kovo/node-compile-cache}"

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
FULL=0
FORCE_FULL_SCOPE="${KOVO_GATE_FULL:-0}"
[[ "${KOVO_GATE_FORCE_FULL:-0}" == 1 ]] && FORCE_FULL_SCOPE=1 # periodic full-corpus CI sweep
PRINT_PLAN=0
PRINT_STATIC_CHECKS=0; PRINT_WITH_UNWIRED=0
PRINT_PARALLELISM=0
PRINT_BUILD_CONSUMERS=0
PREFLIGHT=0
PRINT_PRIORITY=0
DEFER_UNWIRED=0; [[ "${KOVO_GATE_DEFER_UNWIRED:-0}" == "1" ]] && DEFER_UNWIRED=1
PRINT_UNWIRED_POLICY=0
SLICE_ARGS=()
GATE_SHARD=""
GATE_SHARD_ROLE=""
SHARD_FILES_CSV=""
SHARD_FILES_FROM=""
SHARD_BATCH_TOKEN=""
ORIG_ARGS=("$@")
GATE_SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || echo "$0")"
# LOCAL_DISABLED_FORBID_HEAVY (exit 75): a host whose compute-pool registry parks `local` never runs the gate here
# (lib/forbid-local-heavy.mts decides). Only a test fixture that copies this script without scripts/lib lacks it.
FORBID_LOCAL_HEAVY="${GATE_SELF%/*}/lib/forbid-local-heavy.mts"
[[ ! -f "$FORBID_LOCAL_HEAVY" ]] || node "$FORBID_LOCAL_HEAVY" worker-gate.sh "$@" || exit $?
while [[ $# -gt 0 ]]; do
  case "$1" in
    --full) FULL=1; FORCE_FULL_SCOPE=1; shift;;
    --preflight) PREFLIGHT=1; shift;;
    --print-plan) PRINT_PLAN=1; shift;;
    --scope=graph) shift;; # Legacy option. A protected path always selects the full lane.
    --scope) [[ "${2:-}" == "graph" ]] || { echo "worker-gate: --scope only supports 'graph'" >&2; exit 2; }; shift 2;;
    --app|--class|--seed|--split) SLICE_ARGS+=("$1" "${2:?}"); shift 2;;
    --print-static-checks) PRINT_STATIC_CHECKS=1; shift;;
    --with-unwired) PRINT_WITH_UNWIRED=1; shift;;
    --print-parallelism) PRINT_PARALLELISM=1; shift;;
    --print-build-consumers) PRINT_BUILD_CONSUMERS=1; shift;;
    --print-priority) PRINT_PRIORITY=1; shift;;
    --defer-unwired) DEFER_UNWIRED=1; shift;;
    --print-unwired-policy) PRINT_UNWIRED_POLICY=1; shift;;
    --shard) GATE_SHARD="${2:?--shard requires <k>/<n>}"; shift 2;;
    --shard-role) GATE_SHARD_ROLE="${2:?--shard-role requires tests}"; shift 2;;
    --shard-files) SHARD_FILES_CSV="${2:?--shard-files requires <csv>}"; shift 2;;
    --shard-files-from) SHARD_FILES_FROM="${2:?--shard-files-from requires <path>}"; shift 2;;
    --shard-batches) SHARD_BATCH_TOKEN="${2:?--shard-batches requires <token>}"; shift 2;;
    -h|--help) sed -n '2,/^set -uo pipefail/p' "$0" | sed '$d'; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

if (( PREFLIGHT == 1 )) && (( FULL == 1 || ${#SLICE_ARGS[@]} > 0 )); then
  echo "worker-gate: --preflight cannot be combined with --full or a targeted slice" >&2
  exit 2
fi
# CUTOVER-UNWIRED-DEFER (scripts/lib/dispatch-preflight.mts deferUnwiredForTarget): kovo-dispatch defers check-unwired
# for non-main --target-branch preflights. Honored ONLY under --preflight (never a merge gate) on a non-main base; a pool
# remote-gate preflight exports KOVO_MERGE_STREAM_BASE=<target ref> beside a sha KOVO_GATE_BASE_REF, so both are bases.
UNWIRED_POLICY="strict"; MAIN_REF_RE='^(refs/heads/|refs/remotes/origin/|origin/)?main$'
if (( DEFER_UNWIRED == 1 )); then
  if (( PREFLIGHT == 0 )); then UNWIRED_POLICY="strict (defer ignored: not --preflight)"
  elif [[ "${KOVO_GATE_BASE_REF:-main}" =~ $MAIN_REF_RE || "${KOVO_MERGE_STREAM_BASE:-}" =~ $MAIN_REF_RE ]]; then
    UNWIRED_POLICY="strict (defer ignored: main base)"
  else UNWIRED_POLICY="deferred"; fi
fi
if (( PRINT_UNWIRED_POLICY == 1 )); then echo "UNWIRED_POLICY $UNWIRED_POLICY"; exit 0; fi
# GATE-CPU-PRIORITY lanes (scripts/lib/gate-priority-lane.sh owns the lane -> nice/ionice/CPUWeight mapping): landing =
# nice 0, speculative = nice 5, advisory = nice 10 + idle I/O; the gate-slice re-exec below adds the lane CPUWeight. KOVO_GATE_PRIORITY_LANE names the lane (the merge train prefixes
# it on speculative gate commands); without it a --preflight is advisory and any other gate is the landing gate.
# KOVO_GATE_PRIORITY_SET=1 (exported by every gate and by the exec-mode helper) means an enclosing gate tree already
# applied its lane: a nested fixture gate inherits it instead of dropping below the gate. Other print modes never apply.
GATE_PRIORITY_LANE="${KOVO_GATE_PRIORITY_LANE:-}"; GATE_PRIORITY_SOURCE=env
if [[ -z "$GATE_PRIORITY_LANE" && "${KOVO_GATE_PRIORITY_SET:-0}" == "1" ]]; then GATE_PRIORITY_SOURCE=inherited
elif [[ -z "$GATE_PRIORITY_LANE" ]] && (( PREFLIGHT == 1 )); then GATE_PRIORITY_LANE=advisory; GATE_PRIORITY_SOURCE=preflight
elif [[ -z "$GATE_PRIORITY_LANE" ]]; then GATE_PRIORITY_LANE=landing; GATE_PRIORITY_SOURCE=merge-gate
fi
GATE_PRIORITY_LIB="${GATE_SELF%/*}/lib/gate-priority-lane.sh"
GATE_PRIORITY_LINE="GATE_PRIORITY lane=inherited"
# --print-priority applies the lane to this (exiting) shell too, so a test sees the real nice/ionice calls.
if [[ "$GATE_PRIORITY_SOURCE" != inherited ]] \
  && (( PRINT_PLAN + PRINT_STATIC_CHECKS + PRINT_PARALLELISM + PRINT_BUILD_CONSUMERS == 0 )); then
  if [[ -f "$GATE_PRIORITY_LIB" ]]; then
    # shellcheck source=lib/gate-priority-lane.sh
    source "$GATE_PRIORITY_LIB"
    gate_priority_apply "$GATE_PRIORITY_LANE" "$$" || { echo "worker-gate: $GATE_PRIORITY_LINE" >&2; exit 2; }
  else GATE_PRIORITY_LINE="GATE_PRIORITY lane=$GATE_PRIORITY_LANE unapplied(lib/gate-priority-lane.sh missing)"
  fi
  (( PRINT_PRIORITY == 1 )) || echo "worker-gate: $GATE_PRIORITY_LINE source=$GATE_PRIORITY_SOURCE" >&2
fi
if (( PRINT_PRIORITY == 1 )); then echo "$GATE_PRIORITY_LINE source=$GATE_PRIORITY_SOURCE"; exit 0; fi
unset KOVO_GATE_PRIORITY_LANE
export KOVO_GATE_PRIORITY_SET=1
unset KOVO_GATE_DEFER_UNWIRED # resolved above; nested fixture gates never inherit the deferral
# Gate role (scripts/lib/worker-gate-roles.sh): which checks / fast suites this process runs. Unsharded = solo (all).
SHARD_K=1; GATE_ROLE=solo; GATE_RUNS_CHECKS=1; GATE_RUNS_TESTS=1; GATE_ROLE_SKIP_WHY=""
if [[ -n "$GATE_SHARD$GATE_SHARD_ROLE" ]]; then
  [[ -n "$GATE_SHARD" ]] && (( PREFLIGHT == 0 && FULL == 0 && ${#SLICE_ARGS[@]} == 0 )) \
    || { echo "worker-gate: --shard needs <k>/<n> and no --preflight/--full/slice (--shard-role needs --shard)" >&2; exit 2; }
  # shellcheck source=lib/worker-gate-roles.sh
  source "${GATE_SELF%/*}/lib/worker-gate-roles.sh" 2>/dev/null \
    || { echo "worker-gate: --shard needs scripts/lib/worker-gate-roles.sh (missing / unreadable)" >&2; exit 2; }
  gate_role_resolve "$GATE_SHARD" "$GATE_SHARD_ROLE" || exit 2
fi
# --shard-files-from: a list of any length (merge-batch-shard-files.mts), checked by the --shard-files grammar below.
if [[ -n "$SHARD_FILES_FROM" ]]; then
  [[ -z "$SHARD_FILES_CSV" && -f "$SHARD_FILES_FROM" && -r "$SHARD_FILES_FROM" ]] \
    || { echo "worker-gate: --shard-files-from needs a readable file (and no --shard-files)" >&2; exit 2; }
  SHARD_FILES_CSV="$(grep -v '^$' -- "$SHARD_FILES_FROM" | paste -sd, -)"
  [[ -n "$SHARD_FILES_CSV" ]] || { echo "worker-gate: --shard-files-from $SHARD_FILES_FROM lists no tests" >&2; exit 2; }
fi
[[ -z "$SHARD_FILES_CSV" || ( -n "$GATE_SHARD" && "$SHARD_FILES_CSV" =~ ^tests/[A-Za-z0-9_./,-]+$ ) ]] \
  || { echo "worker-gate: --shard-files needs --shard and a comma-separated tests/ file list" >&2; exit 2; }
[[ -z "$SHARD_BATCH_TOKEN" || ( -n "$SHARD_FILES_CSV" && "$SHARD_BATCH_TOKEN" =~ ^[A-Za-z0-9-]{1,64}$ ) ]] \
  || { echo "worker-gate: --shard-batches needs --shard-files and a [A-Za-z0-9-] token" >&2; exit 2; }
(( GATE_RUNS_TESTS == 1 )) || [[ -z "$SHARD_FILES_CSV" ]] \
  || { echo "worker-gate: --shard ${GATE_SHARD} is the check-only role (0 tests): no --shard-files" >&2; exit 2; }

cd "$ROOT"
# Build-artifact consumers (+ check-prod-deps): suites naming build/server|client (as a path or a `'build', 'client'`
# join) or running `npm run build`, and every tests/ui/** suite (boots the built server, so a tests/**-only diff still
# prebuilds on a clean worktree). A bare 'build' token (docker argv, RSC envelopes, temp-repo fixtures) is no reader.
# The one build-consumer predicate: the sharded-gate coordinator routes these to shard 1 via --print-build-consumers.
test_needs_build() {
  case "$1" in tests/ui/*|tests/ux-*|tests/ui-*|tests/e2e-*) return 0;; esac
  grep -Eq "build/(server|client)|['\"]build['\"], *['\"](server|client)['\"]|npm run build" "$1" 2>/dev/null
}
if (( PRINT_BUILD_CONSUMERS == 1 )); then
  while IFS= read -r tf; do [[ -n "$tf" ]] && test_needs_build "$tf" && printf '%s\n' "$tf"; done
  exit 0
fi

# Static/AST/trailer check registry: the single authoritative list (`label<TAB>node<TAB>script<TAB>args`).
# `static_checks_launch` runs node checks in shared-parse lanes (scripts/lib/gate-static.sh), the rest forked.
# `--print-static-checks` exposes the same registry to the standalone runner.
STATIC_LABELS=()
STATIC_SPECS=()
PROD_DEPS_LABEL="production dependency reachability (npm ci --omit=dev)"
PROD_DEPS_CMD=(node scripts/check-prod-deps.ts)
UNWIRED_LABEL="unwired-export ratchet"; UNWIRED_CMD=(node scripts/check-unwired.ts)
static_check() {
  local label="$1"; shift
  local IFS=$'\t'
  STATIC_LABELS+=("$label")
  STATIC_SPECS+=("${label}"$'\t'"$*")
}
# Every static check registers UNCONDITIONALLY in the real repo: a deleted script/baseline must fail its check,
# never silently drop it. Only synthetic fixture mini-repos (explicit KOVO_GATE_FIXTURE_REPO=1) skip absent inputs.
fixture_ships() {
  [[ "${KOVO_GATE_FIXTURE_REPO:-}" == 1 ]] || return 0
  local p; for p in "$@"; do [[ -e "$p" ]] || return 1; done
}
doc_hygiene_checks_declare() {
  if fixture_ships scripts/check-agents-md-size.ts AGENTS.md; then
    static_check "AGENTS.md 22 KB size cap" node scripts/check-agents-md-size.ts
  fi
  if fixture_ships scripts/check-skill-read-limits.ts .agents/skills; then
    static_check "skill docs read_file single-read limit (46,080 B / 800 lines)" node scripts/check-skill-read-limits.ts
  fi
  if fixture_ships scripts/check-agent-docs-tags.ts AGENTS.md .agents; then
    static_check "agent docs historical decision-tag ban" node scripts/check-agent-docs-tags.ts
  fi
}
static_checks_declare() {
  # Public-repo hygiene (<2s): no tracked/untracked plans/, upper-bound-* specs, vuln/decoy ids, or hashed OSS target
  # names (files + msgs).
  fixture_ships scripts/check-no-oss-vuln-leaks.mts &&
    static_check "no OSS vuln/target leaks" node scripts/check-no-oss-vuln-leaks.mts --base "${KOVO_GATE_BASE_REF-main}"
  if fixture_ships scripts/check-provider-secrets.mts; then
    static_check "provider secret shapes (GitHub push protection)" node scripts/check-provider-secrets.mts --base "${KOVO_GATE_BASE_REF-main}"
  fi
  if [[ "${SCOPE_MODE:-full}" != "full" ]]; then
    static_check "confirmation-kernel review" node scripts/check-kernel-review.ts --root . --base "$SCOPE_BASE"
  fi
  if [[ "${SCOPE_MODE:-full}" == "docs-only" ]]; then
    doc_hygiene_checks_declare
    if (( ${#MARKDOWN_FILES[@]} > 0 )); then
      static_check "Markdown formatting" node_modules/.bin/oxfmt --check -- "${MARKDOWN_FILES[@]}"
    fi
    local brief
    for brief in "${BRIEF_FILES[@]}"; do
      static_check "worker brief hygiene ($brief)" node scripts/check-worker-brief.mjs "$brief"
    done
    return
  fi
  static_check "v8 anti-contamination lint" node scripts/check-v8-contamination.ts
  static_check "fixture-contamination ratchet lint" node scripts/check-fixture-contamination.ts
  static_check "direct DB writes ratchet" node scripts/check-direct-db-writes.ts
  static_check "run-scoped state ratchet" node scripts/check-run-scoped-state.ts
  static_check "security-optional & test-seam boundary ratchet" node scripts/check-security-optional.ts
  # SEAM-ADT-AUDIT a (<1s, parser-only): no NEW optional callables / runtime controls on port & seam types.
  if fixture_ships scripts/check-port-optionality.mts; then
    static_check "port/seam optionality shrink-only ratchet" node scripts/check-port-optionality.mts
  fi
  # QA f3b5be6b6 (<1s, parser-only): AST gates peel (x)/as/satisfies/!/<T>x via scripts/lib/ts-unwrap-expression.mts only.
  fixture_ships scripts/check-no-private-ts-unwrap.mts scripts/lib/ts-unwrap-expression.mts &&
    static_check "no private TS expression unwrap in AST gates" node scripts/check-no-private-ts-unwrap.mts
  # QA f25ef5ceb (<2s, parser-only): every pool lease pick is held for its work (pool-lease-hold holdLeaseForWork).
  if fixture_ships scripts/check-pool-lease-held.mts; then
    static_check "pool lease held for work" node scripts/check-pool-lease-held.mts
  fi
  # QA-A0D3863D2 (<1s, parser-only): every oracle-invariants readback pair is ONE reader's (matchReaderBoundReadbackPair).
  if fixture_ships scripts/check-readback-reader-binding.mts src/server/oracle-invariants.ts; then
    static_check "readback pair reader-binding AST guard" node scripts/check-readback-reader-binding.mts
  fi
  # GATE-HOST-ISOLATION (<1s, parser-only): no NEW direct host state-root joins outside scripts/lib/kovo-state-dir.mts.
  if fixture_ships scripts/check-state-dir-reads.mts; then
    static_check "host state-dir direct-read ratchet" node scripts/check-state-dir-reads.mts
  fi
  # TRAIN-RELIABILITY c (<1s, parser-only): tests never touch live repo or host state (QUARANTINE.json, .kovo/,
  # ~/.config/kovo/); the checker's inline ALLOW map is shrink-only.
  if fixture_ships scripts/check-test-live-state.mts; then
    static_check "test live-state guard" node scripts/check-test-live-state.mts
  fi
  fixture_ships scripts/check-zero-contention-registries.ts tests/kernel-parity-pin.test.ts scripts/lib/zero-contention-kinds.mts &&
    static_check "zero-contention registries ratchet + generated per-item indexes" \
      node scripts/check-zero-contention-registries.ts --base "${KOVO_GATE_BASE_REF:-main}"
  static_check "empty-catch lifecycle settlement ratchet" node scripts/check-empty-catch.ts
  static_check "handle-teardown 0-growth AST ratchet" node scripts/check-handle-teardown.ts
  static_check "exhaustive union switch lint" node scripts/check-exhaustive.ts
  static_check "kernel purity ratchet (strict verdict-core)" node scripts/check-kernel-purity.ts --strict-verdict-core
  static_check "layer boundary DAG ratchet" node scripts/check-layer-boundaries.ts
  # Compression & flush law (<0.5s, read-only): open-FN quirk ledgers only shrink vs base; :clean / fp- keys never park.
  if fixture_ships scripts/check-quirk-ratchet.ts; then
    static_check "monotone open-FN quirk ratchet" node scripts/check-quirk-ratchet.ts --base "${KOVO_GATE_BASE_REF-main}"
  fi
  # EXPERIMENT-HARNESS-ARCH b (<1s, parser-only): src/server/experiments/** structural invariants only (manifest,
  # 1-way fence, no cross-experiment imports, no private kernel imports); count/ageDays/loc are informational.
  if fixture_ships scripts/check-experiments.ts; then
    static_check "experiment quarantine guard (structural invariants + inventory)" node scripts/check-experiments.ts
  fi
  # The fast AST boundary check (shared with sim-gate).
  static_check "fast static AST boundary check (WS-20 RegExp/egress)" node scripts/check-boundaries-fast.ts
  static_check "v9 no prose-regex & RegExp ratchet" node scripts/check-no-prose-regex.ts
  if fixture_ships scripts/check-no-semantic-regex.ts scripts/semantic-regex-ratchet.json; then
    static_check "semantic-regex & wordlist ban (monotonic ratchet, tombstones)" node scripts/check-no-semantic-regex.ts
  fi
  fixture_ships scripts/check-prose-coaching-ratchet.mts &&
    static_check "prose coaching identity ratchet" node scripts/check-prose-coaching-ratchet.mts
  # Tenet #2 (bitter lesson): per-layer regex / wordlist heuristic counts under src/server never grow past
  # scripts/bl-heuristic-baseline.json (shrink-only; tighten with --write-baseline).
  if fixture_ships scripts/check-bl-heuristic-ratchet.mts scripts/bl-heuristic-baseline.json; then
    static_check "bl-heuristic regex/wordlist ratchet (Tenet #2)" node scripts/check-bl-heuristic-ratchet.mts
  fi
  # Zero-arbitrary-caps AST guard (Council 7, <2s, parser-only over src/server minus kernel/tests): literal
  # `.slice(0, N)` / `.splice(N)` draws, MAX_/DEFAULT_/_CAP/topN count constants outside run-safety-budgets.ts,
  # literal-limit / unpaged store reads, and engine/discovery word-list regexes, under a per-file down-only
  # ratchet (scripts/arbitrary-caps-baseline.json). Exports main() (in-process runner). With KOVO_GATE_BASE_REF set, the committed baseline
  # must also stay <= the base ref's baseline (a branch cannot raise its own allowance).
  if fixture_ships scripts/check-no-arbitrary-caps.ts; then
    static_check "no-arbitrary-caps AST guard (monotone per-file ratchet)" node scripts/check-no-arbitrary-caps.ts
  fi
  # Council #31 nominal-brand anti-cast AST gate (parser-only, shared parse cache): brands from src/shared/brands.ts
  # are produced only in their scripts/brand-registry.json ownerFile (7 cast-escape vectors + down-only as-any /
  # as-unknown-as ratchet in scripts/brand-casts-baseline.json). Exports main().
  if fixture_ships scripts/check-brand-casts.ts scripts/brand-registry.json; then
    static_check "nominal brand anti-cast AST gate (7 vectors + escape-cast ratchet)" node scripts/check-brand-casts.ts
  fi
  if fixture_ships scripts/check-kernel-identity-primitives.ts scripts/kernel-identity-primitives-baseline.json; then
    static_check "kernel identity-primitive shrink-only ratchet" node scripts/check-kernel-identity-primitives.ts
  fi
  # C78-PROOF-IR w2a: kernel oracle/invariant files outside scripts/obligation-ir-pending.json (shrink-only list,
  # judged vs the base ref) carry no obligation-IR bypass (6 AST rules). Exports main().
  if fixture_ships scripts/check-kernel-obligation-ir.ts scripts/obligation-ir-pending.json; then
    static_check "kernel obligation-IR guard (shrink-only pending list)" \
      node scripts/check-kernel-obligation-ir.ts --base "${KOVO_GATE_BASE_REF-main}"
  fi
  # C29-LATENCY S6 single-source turn-budget AST check (<100ms, parser-only over src/server/engine): the swarm turn
  # ceiling resolves only through resolveSwarmGlobalTurnCeiling (no primitive calls elsewhere, one option-bag key
  # set incl. maxDurationMs, no ad-hoc maxGlobalTurns/maxTotalTurns). Exports main().
  if fixture_ships scripts/check-budget-single-source.ts src/server/engine/coding-swarm/turn-ceiling.ts; then
    static_check "single-source turn-budget resolver AST check" node scripts/check-budget-single-source.ts
  fi
  static_check "extension footprint schema check" node scripts/check-extension-footprint.ts --self-check
  # Bug-museum test-signal canary (~2s): injects each escaped-class fault into a scratch tree and
  # requires the finding ledger to flag its expected row (kill rate must stay N/N; baseline green).
  # Exports main() (in-process runner); it spawns ledger children itself. Scoped skip: unless the gate is forced full,
  # it exits 0 without running when nothing in its declared input scope changed since the base's merge-base.
  if fixture_ships scripts/check-test-signal.ts tests/scenarios/run-ledger.ts; then
    local -a signal_scope=(--skip-unchanged-since "${KOVO_GATE_BASE_REF:-main}")
    [[ "${FORCE_FULL_SCOPE:-0}" == 1 ]] && signal_scope=()
    static_check "bug-museum test-signal canary (finding ledger kill rate)" node scripts/check-test-signal.ts "${signal_scope[@]}"
  fi
  # Confirmation-kernel structural guard (<1s, hermetic): every scripts/kernel-manifest.json file exists on disk
  # (fail closed). Line length is the oxfmt gate's job (KERNEL-OXFMT PR-3). Exports main() (in-process runner).
  if fixture_ships scripts/check-kernel-guards.ts scripts/kernel-manifest.json; then
    static_check "kernel manifest files present" node scripts/check-kernel-guards.ts
  fi
  # C8-S1 raw HTTP status-literal ratchet over kernel-manifest files (<0.5s, TS-AST): per-file counts of raw
  # status heuristics (that should fold through TypedOutcome) never exceed scripts/status-literals-baseline.json;
  # fails closed on an unreadable manifest. Exports main() (in-process runner).
  if fixture_ships scripts/check-status-literals.ts scripts/kernel-manifest.json scripts/status-literals-baseline.json; then
    static_check "kernel raw HTTP status-literal ratchet (TypedOutcome migration)" \
      node scripts/check-status-literals.ts --baseline scripts/status-literals-baseline.json
  fi
  # C60-S1b kernel EvidenceView firewall (~1.5s, one TypeChecker program over kernel-manifest files): migrated files
  # never read raw exchange custody fields / seq-helper order / brand spreads; pending list is shrink-only.
  if fixture_ships scripts/check-kernel-evidence-firewall.ts scripts/kernel-manifest.json scripts/evidence-view-pending.json; then
    static_check "kernel EvidenceView TypeChecker firewall (shrink-only pending)" node scripts/check-kernel-evidence-firewall.ts
  fi
  # QA 0b992cab0 (~4s, TS-AST + TypeChecker over keyed-read candidate files): coding-prove / receipts / kernel never
  # add a lossy last-wins binding read (requestJson fold, folded query record / search params, folded header list,
  # keyed read off a single-value query / header map); per-file pending is shrink-only.
  if fixture_ships scripts/check-lossless-binding-firewall.ts scripts/lib/lossless-binding-keyed-reads.ts scripts/lossless-binding-pending.json; then
    static_check "lossless-binding firewall (shrink-only pending)" node scripts/check-lossless-binding-firewall.ts
  fi
  # QA 282f178e4 (~0.3s, TS-AST over kernel-manifest files): kernel order/window decisions route through the
  # canonical host-order primitive (src/server/kernel/support/host-order.ts); legacy sites are shrink-only pinned.
  if fixture_ships scripts/check-host-order-window.ts scripts/host-order-window-baseline.json; then
    static_check "kernel host-order window guard (shrink-only baseline)" node scripts/check-host-order-window.ts
  fi
  # C84-W4 (M1, ~1.5s, TS-AST): one kernel object-addressing primitive (kernel/support/object-address.ts): no retired
  # control-object-address module, no duplicate address primitives / id-key wordlists, no raw status literals in it.
  if fixture_ships scripts/check-unified-custody-and-address.mts; then
    static_check "unified object-address guard" node scripts/check-unified-custody-and-address.mts
  fi
  # C100 M2 (<1s, TS-AST over src/worker): a live HostWireEventLog is built only by RunWireEventLogs, with a minted key.
  if fixture_ships scripts/check-live-custody.mts; then
    static_check "live wire custody signed-log guard" node scripts/check-live-custody.mts
  fi
  doc_hygiene_checks_declare
  # C8-S6 (<100ms): matrix-sweep actors resolve only through the N-tenant x M-role PrincipalTopologyGraph — no
  # tenant-label literals/preferences, no role-literal actor picks, no local victim resolvers. Exports main().
  if fixture_ships scripts/check-principal-topology.ts src/server/engine/principal-topology.ts; then
    static_check "principal-topology guard (no 2-tenant singleton resolver)" node scripts/check-principal-topology.ts
  fi
  # QA d3b9c4fcf (TS-AST, ~1-2s each): the seam-port ADT ratchets .agents/rules/seam-port-adts.md item 4 says
  # worker-gate enforces (boundary bans + primitive debt); both baselines are shrink-only.
  if fixture_ships scripts/check-adt-boundary-bans.mts; then
    static_check "seam-port ADT boundary bans (shrink-only baseline)" node scripts/check-adt-boundary-bans.mts
  fi
  if fixture_ships scripts/check-adt-primitive-debt.mts; then
    static_check "seam-port ADT primitive debt (shrink-only baseline)" node scripts/check-adt-primitive-debt.mts
  fi
  # Plain-object wire keys (<1s, parser-only): no new plain-{} dictionaries keyed by runtime/wire strings.
  if fixture_ships scripts/check-plain-object-wire-keys.mts scripts/plain-object-wire-keys-baseline.json; then
    static_check "plain-object wire keys (shrink-only baseline)" node scripts/check-plain-object-wire-keys.mts
  fi
  # Plan L3 S5 / M4 seam-reachability guard (<1.5s, parser-only): zero NEW pipeline feature flags (down-only
  # ratchet in scripts/pipeline-flags-baseline.json), CODING_SWARM_TOOLS schemas == dispatchCodingSwarmToolCall cases,
  # every host builtin (kovo-run --prove verdict channel included; retired kovo-http/kovo-prove absent) is dispatched +
  # documented in the bash schema, OPTION7_PI_TOOLS ⊆ CODING_SWARM_TOOLS, no new orphan/phantom skills.
  # Exports main().
  if fixture_ships scripts/check-seam-reachability.ts scripts/pipeline-flags-baseline.json; then
    static_check "seam reachability + zero-new-pipeline-flags ratchet" node scripts/check-seam-reachability.ts
  fi
  # C15-1E architecture anti-entropy ratchets (<0.5s, one text pass + 3-file AST over src/server): monotone
  # down-only per-key counts for G2 composition-root constructions, G3 optional DI-bag fields, G4 duplicate
  # tool-name sets, G5 process.env reads / `= process.env` defaults, G7 >=300-char packed lines and engine
  # effective lines (max(lines, ceil(bytes/100))). Exports main().
  if fixture_ships scripts/check-architecture-ratchets.ts scripts/architecture-ratchets-baseline.json; then
    static_check "architecture anti-entropy ratchets (G2/G3/G4/G5/G7 monotone)" node scripts/check-architecture-ratchets.ts
  fi
  # Test10x W2A single-pass repo invariants (<2s): every auto-discovered scripts/static-invariants/<rule>.mts (former
  # repo-wide guard tests) over ONE shared walk / read / parse of the tree. Exports main().
  if fixture_ships scripts/check-repo-invariants.mts scripts/static-invariants; then
    static_check "single-pass repo invariants (scripts/static-invariants/*.mts)" node scripts/check-repo-invariants.mts
  fi
  # OXFMT-SETUP step 1 changed-files formatter gate (<0.5s): new + already-canonical changed files must be
  # oxfmt-canonical; legacy files only fail on NEW >140-char packed lines; kernel files are gated too. Exports
  # main(). No explicit base -> the script's main/origin/main/HEAD~1 fallback.
  if fixture_ships scripts/check-oxfmt-changed.mjs .oxfmtrc.json node_modules/.bin/oxfmt; then
    local fmt_base="${KOVO_GATE_BASE_REF:-${KOVO_CONTRACT_BASE:-}}"
    if [[ "${SCOPE_MODE:-full}" == "scripts-only" ]]; then
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs --base "$SCOPE_BASE" --working
    elif [[ -n "$fmt_base" ]]; then
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs --base "$fmt_base"
    else
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs
    fi
  fi
  if [[ -n "${SCRIPT_LINT_FILES[*]+set}" ]]; then # scripts-only / graph-lane scripts+tests diff (unset: --print-static-checks)
    local oxlint_bin
    if [[ -x node_modules/.bin/oxlint ]]; then
      oxlint_bin=node_modules/.bin/oxlint
    else
      oxlint_bin="$(type -P oxlint)"
    fi
    if [[ -n "$oxlint_bin" ]]; then
      static_check "oxlint changed scripts and tests" "$oxlint_bin" -- "${SCRIPT_LINT_FILES[@]}"
    fi
  fi
  # Every static bare-package import reachable at runtime (scripts/serve.ts closure + src/server/**, plus
  # bundler externals in build/server/** whenever it exists, e.g. on merge-stream's merged tree) must
  # survive `npm ci --omit=dev` (v0.0.3 container boot crash: ERR_MODULE_NOT_FOUND 'typescript').
  # While a background `vite build` is in flight (PREBUILD_BG=1) it is NOT dropped: it is pulled out of
  # the registry and launched the moment the build finishes (see `prebuild_harvest`).
  if (( ${PREBUILD_BG:-0} == 0 )); then
    static_check "$PROD_DEPS_LABEL" "${PROD_DEPS_CMD[@]}"
  fi
  local contract_base="${KOVO_CONTRACT_BASE:-${KOVO_GATE_BASE_REF:-}}"
  if [[ -n "$contract_base" ]]; then
    static_check "contract-change trailer lint" node scripts/check-contract-change.ts --base "$contract_base"
    static_check "verdict-flip & gate-repair guard" node scripts/check-verdict-flip.ts --base "$contract_base"
  else
    static_check "contract-change trailer lint" node scripts/check-contract-change.ts
    static_check "verdict-flip & gate-repair guard" node scripts/check-verdict-flip.ts
  fi
}
# Resource-aware parallelism plan (low-CPU / CI guard + tsc heap); see the header.
gate_parallelism_plan() {
  local cpus="${KOVO_GATE_CPUS:-}" mem="${KOVO_GATE_MEM_MB:-}" heap="${KOVO_TSC_HEAP_MB:-}" mem_jobs reserve
  if ! [[ "$cpus" =~ ^[1-9][0-9]*$ ]]; then
    cpus="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
    [[ "$cpus" =~ ^[1-9][0-9]*$ ]] || cpus=4
  fi
  if ! [[ "$mem" =~ ^[1-9][0-9]*$ ]]; then
    mem="$(sed -n 's/^MemTotal:[[:space:]]*\([0-9][0-9]*\) kB$/\1/p' /proc/meminfo 2>/dev/null | head -1)"
    if [[ "$mem" =~ ^[0-9]+$ ]]; then mem=$(( mem / 1024 )); else mem=8192; fi
    (( mem > 0 )) || mem=8192
  fi
  GATE_CPUS="$cpus"
  GATE_MEM_MB="$mem"
  GATE_CI=0
  [[ "${CI:-}" =~ ^(1|true|TRUE)$ ]] && GATE_CI=1
  GATE_LOW_CPU=0
  (( cpus <= 4 || GATE_CI == 1 )) && GATE_LOW_CPU=1
  if [[ -n "${KOVO_FAST_TEST_JOBS:-}" ]]; then
    GATE_FAST_JOBS="$KOVO_FAST_TEST_JOBS"
    GATE_FAST_JOBS_SOURCE="env"
  elif (( GATE_LOW_CPU == 1 )) || [[ "${KOVO_POOL_REMOTE:-0}" == "1" && "${KOVO_POOL_JOB_KIND:-}" == *-gate ]]; then
    # Headless pool-node gate (pool-exec env): min(24, cpus - (max(4, cpus/4) + 2)) keeps cores free for the
    # single-threaded tsc + strict-scope typecheckers; still <= 1 job / 1.5 GiB.
    reserve=$(( cpus / 4 ))
    if (( GATE_LOW_CPU == 0 )); then (( reserve >= 4 )) || reserve=4; reserve=$(( reserve + 2 )); fi
    (( reserve >= 1 )) || reserve=1
    (( GATE_RUNS_CHECKS == 1 )) || reserve=0 # a test-shard role starts no tsc / strict-scope / static lane
    GATE_FAST_JOBS=$(( cpus - reserve ))
    (( GATE_FAST_JOBS >= 2 )) || GATE_FAST_JOBS=2
    (( GATE_FAST_JOBS <= 24 )) || GATE_FAST_JOBS=24
    mem_jobs=$(( mem / 1536 ))
    (( mem_jobs >= 1 )) || mem_jobs=1
    (( GATE_FAST_JOBS <= mem_jobs )) || GATE_FAST_JOBS="$mem_jobs"
    GATE_FAST_JOBS_SOURCE="low-cpu-guard"; (( GATE_LOW_CPU == 1 )) || GATE_FAST_JOBS_SOURCE="headless-pool-node"
  elif [[ "${KOVO_POOL_REMOTE:-0}" != "1" ]]; then
    # FIX-LOCAL-CPU-SATURATION b: the interactive workstation (never a headless pool node, which always runs with
    # KOVO_POOL_REMOTE=1) caps the fast suites at min(6, cpus - 1, 1 job / 1.5 GiB) to keep desktop headroom.
    GATE_FAST_JOBS=$(( cpus - 1 )); (( GATE_FAST_JOBS <= 6 )) || GATE_FAST_JOBS=6
    mem_jobs=$(( mem / 1536 )); (( mem_jobs >= 1 )) || mem_jobs=1
    (( GATE_FAST_JOBS <= mem_jobs )) || GATE_FAST_JOBS="$mem_jobs"
    GATE_FAST_JOBS_SOURCE="interactive-local-cap"
  else
    GATE_FAST_JOBS=""
    GATE_FAST_JOBS_SOURCE="run-fast-tests-default"
  fi
  if [[ "${NODE_OPTIONS:-}" == *--max-old-space-size* ]]; then
    GATE_TSC_HEAP_MB=""
    GATE_TSC_HEAP_SOURCE="NODE_OPTIONS"
  elif [[ "$heap" =~ ^[1-9][0-9]*$ ]]; then
    GATE_TSC_HEAP_MB="$heap"
    GATE_TSC_HEAP_SOURCE="env"
  else
    heap=$(( mem * 6 / 10 ))
    (( heap >= 4096 )) || heap=4096
    (( heap <= 8192 )) || heap=8192
    GATE_TSC_HEAP_MB="$heap"
    GATE_TSC_HEAP_SOURCE="auto"
  fi
}
gate_parallelism_plan
if (( PRINT_PARALLELISM == 1 )); then
  printf '{"cpus":%s,"memMb":%s,"ci":%s,"lowCpu":%s,"fastTestJobs":%s,"fastTestJobsSource":"%s","tscHeapMb":%s,"tscHeapSource":"%s"}\n' \
    "$GATE_CPUS" "$GATE_MEM_MB" "$([[ $GATE_CI -eq 1 ]] && echo true || echo false)" \
    "$([[ $GATE_LOW_CPU -eq 1 ]] && echo true || echo false)" \
    "$([[ "$GATE_FAST_JOBS" =~ ^[0-9]+$ ]] && echo "$GATE_FAST_JOBS" || echo null)" "$GATE_FAST_JOBS_SOURCE" \
    "${GATE_TSC_HEAP_MB:-null}" "$GATE_TSC_HEAP_SOURCE"
  exit 0
fi
# Re-exec once in kovo-gates.slice (scope mode exec()s, so the gate's exit code propagates unchanged). The scope carries
# the lane's CPUWeight / IOWeight (gate-priority-lane.sh, proven by an attesting probe scope); a failed probe (e.g. no
# cpu controller) keeps today's unweighted scope and no usable slice runs unsliced, each after one named stderr line.
if (( PRINT_PLAN == 0 && PREFLIGHT == 0 && PRINT_STATIC_CHECKS == 0 )) && [[ "${KOVO_GATE_SLICED:-0}" != "1" && -z "${CI:-}" ]]; then
  if GATE_SLICE_OUT="$(node scripts/lib/worker-memcap.mjs gate-slice-argv)" && mapfile -t GATE_SLICE_ARGV <<<"$GATE_SLICE_OUT"; then
    GATE_SCOPE_ARGV=("${GATE_SLICE_ARGV[@]}")
    if [[ -n "$GATE_PRIORITY_LANE" ]] && declare -F gate_priority_scope_probe >/dev/null; then
      gate_priority_scope_probe "$GATE_PRIORITY_LANE" "${GATE_SLICE_ARGV[@]}" && GATE_SCOPE_ARGV=("${GATE_PRIORITY_SCOPE_ARGV[@]}")
      echo "worker-gate: $GATE_PRIORITY_CGROUP_LINE" >&2
    fi
    exec systemd-run --user --scope --quiet --collect "${GATE_SCOPE_ARGV[@]}" -- \
      env KOVO_GATE_SLICED=1 bash "$GATE_SELF" "${ORIG_ARGS[@]}"
  fi
  echo "worker-gate: GATE_PRIORITY_CGROUP_UNAVAILABLE lane=${GATE_PRIORITY_LANE:-inherited}" \
    "reason=gate-slice:${GATE_SLICE_OUT:-probe-failed}; running unsliced" >&2
fi
[[ "$GATE_FAST_JOBS_SOURCE" =~ ^(low-cpu-guard|headless-pool-node|interactive-local-cap)$ ]] \
  && export KOVO_FAST_TEST_JOBS="$GATE_FAST_JOBS" KOVO_FAST_TEST_JOBS_AUTO=1
# One host-gate identity for every fast-test run of this gate (run-fast-tests.sh divides auto jobs by live gates).
export KOVO_GATE_HOST_ID=$$
# Shards 2..K of a sharded gate (remote-sharded-gate.mts): the coordinator routed every build consumer to shard 1.
# Read once and unset (after the slice re-exec above) so fixture gates nested in this gate's suites never inherit it.
GATE_SKIP_PREBUILD=0; [[ "${KOVO_GATE_SKIP_PREBUILD:-0}" == "1" ]] && GATE_SKIP_PREBUILD=1
unset KOVO_GATE_SKIP_PREBUILD
if (( GATE_SKIP_PREBUILD == 1 )); then
  (( SHARD_K > 1 )) || { echo "worker-gate: KOVO_GATE_SKIP_PREBUILD=1 needs --shard <k>/<n> with k > 1" >&2; exit 2; }
  IFS=, read -r -a SKIP_PREBUILD_HEAD <<<"$SHARD_FILES_CSV"
  for tf in "${SKIP_PREBUILD_HEAD[@]}"; do
    test_needs_build "$tf" || continue
    echo "worker-gate: KOVO_GATE_SKIP_PREBUILD=1 but build consumer $tf is in shard ${GATE_SHARD}'s head" >&2; exit 2
  done
fi

if (( PRINT_STATIC_CHECKS == 1 )); then
  static_checks_declare
  # Pre-enqueue (scripts/lib/pre-enqueue-static-ratchets.mts) runs this same list, check-unwired included.
  (( PRINT_WITH_UNWIRED == 0 )) || static_check "$UNWIRED_LABEL" "${UNWIRED_CMD[@]}"
  printf '%s\n' "${STATIC_SPECS[@]}"
  exit 0
fi

# Guard the coordinator's primary checkout on main: a subagent writing here instead of its worktree
# corrupts production runs (seen: a TS parameter property broke `Execution --no-llm`).
# Primary checkouts have a `.git` directory; linked worktrees have a `.git` file.
if [[ "$PRINT_PLAN" -eq 0 && -d "$ROOT/.git" && "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" == "main" ]]; then
  if [[ "${WORKER_GATE_ALLOW_DIRTY_MAIN:-0}" != "1" && -n "$(git status --porcelain -uno 2>/dev/null | head -1)" ]]; then
    echo "FAIL: main checkout has uncommitted tracked changes; subagents must work in their worktrees (coordinator override: WORKER_GATE_ALLOW_DIRTY_MAIN=1)." >&2
    git status --porcelain -uno | head -5 >&2
    exit 1
  fi
fi

# Compute one plan for both execution and the merge/shard pre-build callers.
SCOPE_MODE=full
SCOPE_REASON="could not resolve gate scope"
RUN_TSC=1
RUN_UNWIRED=1
RUN_STRICT_SCOPE=1
TESTS_ONLY=0
FAST_TEST_MODE=full
CHANGED_FILE_COUNT=0
FAST_TEST_TOTAL=""
SCOPED_TEST_FILES=()
MARKDOWN_FILES=()
BRIEF_FILES=()
REFERENCE_TEST_FILES=()
SCRIPT_LINT_FILES=()
SCOPE_BASE=""
# Preflight affected-suite plan (filled by the plan below; `error` when the plan itself cannot be resolved).
PREFLIGHT_TEST_MODE="error"
PREFLIGHT_TEST_REASON="gate plan unavailable"
PREFLIGHT_TEST_FILES=()
PREFLIGHT_DEFERRED_COUNT=0

# The plan's `test-impact: graph_cache` lookup lines (test-impact-graph-cache.mts) are lifted into the gate scope
# header; every other plan stderr line passes through. --print-plan passes all stderr through (its callers read it).
GRAPH_CACHE_LINES=()
PLAN_ERR="$(mktemp "$KOVO_TMPDIR/kovo-gate-plan-err-XXXXXX")" || exit 2
SCOPE_PLAN_RC=0
SCOPE_PLAN="$(FORCE_FULL_SCOPE="$FORCE_FULL_SCOPE" PRINT_PLAN="$PRINT_PLAN" PREFLIGHT="$PREFLIGHT" \
  SHARD="$GATE_SHARD" SLICE_COUNT="${#SLICE_ARGS[@]}" node - 2>"$PLAN_ERR" <<'EOF'
const { execFileSync } = require('node:child_process');
const { lstatSync, readFileSync } = require('node:fs');
const { basename, extname, join } = require('node:path');
const { pathToFileURL } = require('node:url');
const root = process.cwd();
const git = (...args) => execFileSync('git', ['--literal-pathspecs', ...args], {
  stdio: ['ignore', 'pipe', 'ignore'],
});
const decode = (raw) => new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
const gitText = (...args) => decode(git(...args)).trim();
const full = (reason, baseRef = null, changedFiles = []) => ({
  mode: 'full', reason, baseRef, changedFiles, runTsc: true, runUnwired: true, runStrictScope: true, testsOnly: false,
  fastTestMode: 'full', scopedTestFiles: [],
});
// Pure tests/** diffs leave the strict-scope programs' inputs unchanged unless a changed file falls under one of their
// include globs (literal prefix before the first wildcard). Unreadable configs or inherited includes fail closed (run).
function strictScopeInputTouched(files) {
  return ['tsconfig.strict.json', 'tsconfig.scripts.json'].some((config) => {
    let include;
    try {
      ({ include } = JSON.parse(readFileSync(join(root, config), 'utf8')));
    } catch (err) {
      return err?.code !== 'ENOENT';
    }
    if (!Array.isArray(include)) return true;
    const prefixes = include.map((glob) => String(glob).split(/[*?{[]/)[0]);
    return files.some((file) => prefixes.some((prefix) => file.startsWith(prefix)));
  });
}

function paths(raw) {
  if (raw.length === 0) return [];
  const names = decode(raw).split('\0');
  if (names.pop() !== '' || names.some((name) =>
    /[\\\x00-\x1f\x7f]/.test(name) || name.trim() !== name ||
    name.split('/').some((part) => !part || part === '.' || part === '..')
  )) throw new Error('ambiguous Git path list');
  return names;
}

let staticBase = null;
const withStaticBase = (plan) => !staticBase || !plan.baseRef || staticBase === plan.baseRef ? plan : { ...plan,
  baseRef: staticBase, selectBaseRef: plan.baseRef, reason: 'selection base ' + plan.baseRef + '; ' + plan.reason };
async function classify() {
  if (process.env.FORCE_FULL_SCOPE === '1') return full('forced full gate (KOVO_GATE_FULL=1, KOVO_GATE_FORCE_FULL=1, or --full)');
  if (process.env.SHARD || process.env.SLICE_COUNT !== '0') return full('gate shard or targeted slice requested');
  let baseRef = null;
  let changedFiles = [];
  try {
    const ref = process.env.KOVO_GATE_BASE_REF ?? 'main';
    if (!ref.trim()) return full('empty base ref');
    const mergeBase = (r) => gitText('merge-base', '--all', gitText('rev-parse', '--verify', '--end-of-options', r + '^{commit}'), 'HEAD');
    // KOVO_GATE_SELECT_BASE_REF (merge-batch incremental re-gate, scripts/lib/merge-batch-regate.mts): the fast-suite
    // selection diffs <it>...HEAD (moved base range + group); SCOPE_BASE (range-wide static checks) stays the real base.
    staticBase = mergeBase(ref);
    baseRef = process.env.KOVO_GATE_SELECT_BASE_REF ? mergeBase(process.env.KOVO_GATE_SELECT_BASE_REF) : staticBase;
    const sha = (r) => /^[0-9a-f]+$/.test(r);
    if (!sha(baseRef) || !sha(staticBase) || git('ls-files', '-z', '--unmerged').length) return full('ambiguous Git diff');
    const diff = (...args) => paths(git('diff', '--name-only', '-z', '--no-renames',
      '--no-ext-diff', '--ignore-submodules=none', ...args, '--'));
    const worktreeLinks = new Set(['node_modules', 'worker/node_modules', 'build']);
    const stat = (file) => lstatSync(join(root, file), { throwIfNoEntry: false });
    const untracked = paths(git('ls-files', '-z', '--others', '--exclude-standard')).filter(
      (file) => !(worktreeLinks.has(file) && stat(file)?.isSymbolicLink()),
    );
    changedFiles = [...new Set([
      ...diff(baseRef + '...HEAD'), ...diff('--cached'), ...diff(), ...untracked,
    ])].sort();
    if (!changedFiles.length) return full('empty changed-file list', baseRef);

    const testsOrScripts = (f) => /^(?:scripts|tests)\//.test(f);
    const lintable = (file) => /\.(?:[mc]?[jt]s|[jt]sx)$/.test(file) && stat(file);
    const codePath = /^(?:src|worker|packages|\.github|\.githooks|benchmarks|public|drizzle|local-lab|dist|build|node_modules)\//;
    const config = /(?:^\.|^Dockerfile|^docker-compose|^tsconfig.*\.json$|\.config\.|\.(?:json[5c]?|ya?ml|toml|ini|cfg|conf)$)/i;
    // The gate runner (test-impact-routes `gateRunnerFiles`, the one list) always runs the full lane; the selector's
    // own code is graph-scoped (gate-lane-plan.mts unions the base selector). Without the selector shipped, every
    // changed script is hard-protected (nothing can scope it).
    const machineryPaths = changedFiles.filter((f) => f.startsWith('scripts/') || f === 'docs/reverify-v5.sh');
    const classifierFiles = !machineryPaths.length ? new Set() : !stat('scripts/lib/test-impact.ts') ? new Set(machineryPaths)
      : (await import(pathToFileURL(join(root, 'scripts/lib/test-impact.ts')))).gateRunnerFiles();
    // Data JSON routed by test-impact's dataFileRoute (flat scripts/*.json rows, parity corpus/pin-signatures; non-`full`)
    // is a code path for every non-preflight gate's graph selector (its guard suites). Other JSON + parity code: hard.
    // Preflight joins that lane ONLY for a purely additive R3-05 pin diff: every path a flat corpus / pin-signature
    // JSON file absent at both bases (R305-FLOOD-HOLISTIC-FIX a). Any edit/delete/code/other path stays full.
    const parityPin = /^tests\/parity\/(?:corpus|pin-signatures)\/[^/]+\.json$/;
    const graphEligible = process.env.PREFLIGHT !== '1' || changedFiles.every((f) => parityPin.test(f) &&
      stat(f)?.isFile() && [baseRef, staticBase].every((ref) => !git('ls-tree', '-z', ref, '--', f).length));
    const dataJson = graphEligible ? changedFiles.filter((f) => /^(?:scripts|tests\/parity)\/.+\.json$/.test(f) && stat(f)?.isFile()) : [];
    const { dataFileRoute } = dataJson.length ? await import(pathToFileURL(join(root, 'scripts/lib/test-impact.ts'))) : {};
    const routedJson = new Set(dataJson.filter((file) => (dataFileRoute(file)?.mode ?? 'full') !== 'full'));
    const hardProtected = (file) => !routedJson.has(file) && (config.test(basename(file)) || classifierFiles.has(file) ||
      /^tests\/(?:parity|kernel-prop)\//.test(file) || stat(file)?.isFile() === false);
    // FAST_LANE / mode= name the exact path that forced the full lane (a hard-protected one wins over plain code).
    const hardPath = changedFiles.find(hardProtected);
    // Routed data (e.g. the timings seed the train autofix touches on most batches) is named only when no code path
    // is in the diff: a full lane forced by co-changed code must not be attributed to an earlier-sorted data file.
    const protectedPath = hardPath ?? changedFiles.find((file) => codePath.test(file)) ??
      changedFiles.find((file) => routedJson.has(file));
    const why = 'touches code/config path: ' + protectedPath + (hardPath ? ' (hard-protected)' : '');
    if (hardPath || (protectedPath && !graphEligible)) return full(why, baseRef, changedFiles);
    const markdown = (file) => /\.md$/i.test(file);
    const docs = changedFiles.every((file) => /^(?:\.agents|docs)\//.test(file) ||
      (!testsOrScripts(file) && markdown(file)));
    // Every non-preflight diff but a docs-only one (code, routed data, scripts/tests/docs) takes the graph lane: every
    // check still runs; fast suites come from gate-lane-plan.mts (kernel-core lane for kernel files / modified kernel
    // tests, base ∪ tip selector for a selector diff). Worker --preflight keeps basename pairing below.
    if (protectedPath || (process.env.PREFLIGHT !== '1' && !docs)) {
      const reason = protectedPath ? why : 'script, test and doc paths';
      const lanePlan = 'scripts/lib/gate-lane-plan.mts';
      if (!stat(lanePlan)) return full(reason + '; graph selector not shipped', baseRef, changedFiles);
      const { planGateGraphLane } = await import(pathToFileURL(join(root, lanePlan)));
      const graph = await planGateGraphLane({ root, changedFiles, baseRef, trustedRef: staticBase });
      if (graph.kind !== 'graph') return full(routedJson.has(protectedPath) ? graph.reason + ' (routed data ' + protectedPath +
        ' alone stays scoped)' : reason + '; ' + graph.reason, baseRef, changedFiles);
      const lane = (process.env.KOVO_MERGE_STREAM_BASE ? 'merge gate ' : 'gate ') + graph.reason;
      const testsOnly = changedFiles.every((file) => file.startsWith('tests/'));
      return { ...full(lane, baseRef, changedFiles), mode: 'graph', fastTestMode: 'scoped', scopedTestFiles: graph.selectedTests,
        fastTestCount: graph.fastTestCount, testsOnly, runStrictScope: !testsOnly || strictScopeInputTouched(changedFiles),
        scriptLintFiles: changedFiles.every(testsOrScripts) ? changedFiles.filter(lintable) : [] };
    }
    if (!docs && !changedFiles.every(testsOrScripts)) {
      return full('path outside fast-lane allowlists', baseRef, changedFiles);
    }

    // Preflight / docs only here: a kernel file in a graph-eligible diff took the kernel-core lane above.
    const { loadKernelManifestStrict } = await import(pathToFileURL(join(root, 'scripts/gen-kernel-manifest.ts')));
    const { files: kernel } = loadKernelManifestStrict(root, { manifestPath: 'scripts/kernel-manifest.json' });
    const kernelFile = changedFiles.find((file) => kernel.has(file));
    if (kernelFile) return full('touches confirmation-kernel file: ' + kernelFile, baseRef, changedFiles);

    if (docs) {
      const markdownFiles = changedFiles.filter((file) => markdown(file) && stat(file));
      const briefFiles = markdownFiles.filter((file) =>
        /(?:^|\/)worker-briefs\//.test(file) || /^worker-brief(?:[-.].+)?\.md$/i.test(basename(file)),
      );
      return {
        ...full('documentation and skill paths', baseRef, changedFiles),
        mode: 'docs-only', runTsc: false, runStrictScope: false, runUnwired: false,
        fastTestMode: 'skip', markdownFiles, briefFiles,
      };
    }

    const { isKernelOrCriticalTestFile, parseTestFileTags } =
      await import(pathToFileURL(join(root, 'scripts/test-tiers.ts')));
    const selected = new Set();
    // A changed script/helper/fixture with no same-named suite can break any caller: run the full fast suite.
    let unpaired = null;
    for (const file of changedFiles) {
      if (file.startsWith('scripts/') || !file.endsWith('.test.ts')) {
        const test = file.startsWith('scripts/') ? 'tests/' + basename(file, extname(file)) + '.test.ts' : null;
        if (test && stat(test)?.isFile()) selected.add(test);
        else unpaired ??= file;
        continue;
      }
      if (!stat(file) || isKernelOrCriticalTestFile(file) || /(?:^|[/-])kernel(?:[./-]|$)/.test(file)) {
        return full('touches protected or deleted test: ' + file, baseRef, changedFiles);
      }
      // A staged or previous version can still carry a kernel tag removed in the working tree.
      const sources = [readFileSync(join(root, file), 'utf8')];
      for (const tree of [baseRef, 'HEAD']) {
        if (git('ls-tree', '-z', tree, '--', file).length) sources.push(decode(git('show', tree + ':' + file)));
      }
      if (git('ls-files', '-z', '--stage', '--', file).length) sources.push(decode(git('show', ':' + file)));
      if (sources.some((source) => parseTestFileTags(source).kernel)) {
        return full('touches kernel-tagged test: ' + file, baseRef, changedFiles);
      }
      selected.add(file);
    }
    // Suites that import, spawn, or path-reference a changed script (transitively through other scripts) observe it
    // even without a same-named pair. A deleted script has no graph node left to reach: run the full fast suite.
    const changedScripts = changedFiles.filter((file) => file.startsWith('scripts/'));
    unpaired ??= changedScripts.find((file) => !stat(file));
    const referenceTestFiles = [];
    if (changedScripts.length) {
      const { scriptReferenceTests } = await import(pathToFileURL(join(root, 'scripts/lib/preflight-test-select.ts')));
      referenceTestFiles.push(...scriptReferenceTests(root, changedScripts).filter((test) => !selected.has(test)));
    }
    for (const test of referenceTestFiles) selected.add(test);
    const scoped = selected.size > 0 && !unpaired;
    const testsOnly = changedFiles.every((file) => file.startsWith('tests/'));
    return {
      ...full('script and test paths' + (unpaired ? '; no paired suite for ' + unpaired : ''), baseRef, changedFiles),
      mode: 'scripts-only', fastTestMode: scoped ? 'scoped' : 'full', scopedTestFiles: scoped ? [...selected].sort() : [],
      referenceTestFiles: scoped ? referenceTestFiles : [],
      testsOnly, runStrictScope: !testsOnly || strictScopeInputTouched(changedFiles),
      scriptLintFiles: changedFiles.filter(lintable),
    };
  } catch {
    return full('could not classify Git diff or verify kernel membership', baseRef, changedFiles);
  }
}

// --preflight: the nearest affected fast suites of the same diff within a wall-clock budget (none for skip lanes).
async function withPreflight(plan) {
  if (process.env.PREFLIGHT !== '1') return plan;
  const skip = (reason) => ({ ...plan, preflight: { mode: 'skip', reason, selectedTests: [], deferredTests: [] } });
  if (process.env.KOVO_PREFLIGHT_SKIP_TESTS === '1') return skip('KOVO_PREFLIGHT_SKIP_TESTS=1');
  if (plan.fastTestMode === 'skip' || !plan.changedFiles.length) return skip('no suites for this diff (' + plan.reason + ')');
  const { selectGatePreflightTests } = await import(pathToFileURL(join(root, 'scripts/lib/preflight-test-select.ts')));
  const { readGateFailureHistory } = await import(pathToFileURL(join(root, 'scripts/lib/gate-failure-history.mts')));
  const gateFailures = readGateFailureHistory(root, process.env);
  return { ...plan, preflight: selectGatePreflightTests(root, plan.changedFiles, process.env, gateFailures) };
}

function render(plan) {
  if (process.env.PRINT_PLAN === '1') return JSON.stringify(plan);
  const sh = (value) => "'" + String(value).replace(/'/g, "'\\''") + "'";
  const array = (files = []) => '(' + files.map(sh).join(' ') + ')';
  const pf = plan.preflight;
  return [
    ...(pf ? ['PREFLIGHT_TEST_MODE=' + sh(pf.mode), 'PREFLIGHT_TEST_REASON=' + sh(pf.reason),
      'PREFLIGHT_TEST_FILES=' + array(pf.selectedTests), 'PREFLIGHT_DEFERRED_COUNT=' + pf.deferredTests.length] : []),
    'SCOPE_MODE=' + sh(plan.mode), 'SCOPE_REASON=' + sh(plan.reason), 'SCOPE_BASE=' + sh(plan.baseRef ?? ''),
    'RUN_TSC=' + Number(plan.runTsc), 'RUN_UNWIRED=' + Number(plan.runUnwired),
    'RUN_STRICT_SCOPE=' + Number(plan.runStrictScope), 'TESTS_ONLY=' + Number(plan.testsOnly),
    'FAST_TEST_MODE=' + sh(plan.fastTestMode), 'CHANGED_FILE_COUNT=' + plan.changedFiles.length,
    'FAST_TEST_TOTAL=' + sh(plan.fastTestCount ?? ''),
    'SCOPED_TEST_FILES=' + array(plan.scopedTestFiles), 'REFERENCE_TEST_FILES=' + array(plan.referenceTestFiles),
    'MARKDOWN_FILES=' + array(plan.markdownFiles),
    'BRIEF_FILES=' + array(plan.briefFiles), 'SCRIPT_LINT_FILES=' + array(plan.scriptLintFiles),
  ].join('\n');
}
classify().then(withStaticBase).then(withPreflight).then((plan) => process.stdout.write(render(plan)));
EOF
)" || SCOPE_PLAN_RC=$?
if (( PRINT_PLAN == 1 )); then cat -- "$PLAN_ERR" >&2
else
  grep -v '^test-impact: graph_cache ' -- "$PLAN_ERR" >&2
  mapfile -t GRAPH_CACHE_LINES < <(grep '^test-impact: graph_cache ' -- "$PLAN_ERR")
fi
rm -f -- "$PLAN_ERR"
if (( SCOPE_PLAN_RC == 0 )); then
  if (( PRINT_PLAN == 1 )); then
    printf '%s\n' "$SCOPE_PLAN"
    exit 0
  fi
  eval "$SCOPE_PLAN"
elif (( PRINT_PLAN == 1 )); then
  printf '%s%s\n' '{"mode":"full","runTsc":true,"runUnwired":true,"runStrictScope":true,"testsOnly":false,' \
    '"fastTestMode":"full","scopedTestFiles":[]}'
  exit 0
fi

FAST_CMD=(bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json)
# PSI burst pacing (scripts/psi-burst-gate.mts): tsc / fast-suite bursts self-pace on live /proc/pressure + run queues.
# Merge gates run at `gate` priority (admitted at once, never parked behind workers); KOVO_PSI_BURST_GATE=0 opts out.
PSI_BURST_PRIORITY=burst; [[ -z "${KOVO_MERGE_STREAM_BASE:-}" ]] || (( PREFLIGHT == 1 )) || PSI_BURST_PRIORITY=gate
# KOVO_MERGE_GATE=1 marks a merge gate (solo or shard) for run-fast-tests' reserved slot floor (dynamic-test-slots.mts).
if [[ "$PSI_BURST_PRIORITY" == gate ]]; then export KOVO_MERGE_GATE=1; else unset KOVO_MERGE_GATE; fi
psi_burst() { local l="$1"; shift; [[ -f scripts/psi-burst-gate.mts ]] || { "$@"; return; }
  node scripts/psi-burst-gate.mts --label "$l" --priority "$PSI_BURST_PRIORITY" -- "$@"; }
FAST_SEL_ARGS=()
if [[ "$FAST_TEST_MODE" == "scoped" ]]; then
  for tf in "${SCOPED_TEST_FILES[@]}"; do FAST_SEL_ARGS+=(--file "$tf"); done
elif [[ -n "$GATE_SHARD" ]] && (( GATE_RUNS_TESTS == 1 )); then
  FAST_SEL_ARGS=(--shard "$GATE_SHARD")
fi
# The runner can exclude explicit --file selections (quarantine/tiers). A scoped run must never pass with zero suites.
fast_selection_runnable() {
  "${FAST_CMD[@]}" --check-only --json "${FAST_SEL_ARGS[@]}" | node -e '
    const inventory = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
    process.exit(inventory.ok && inventory.selectedFiles?.length > 0 ? 0 : 1);
  ' 2>/dev/null
}
PREFLIGHT_BUILD_DEFERRED=0
if (( PREFLIGHT == 1 )); then
  # Nearest affected fast suites within the budget (scripts/lib/preflight-test-select.ts). Preflight never runs the
  # vite prebuild: build-artifact consumers are deferred to the merge gate (check-prod-deps scans an existing build/).
  FAST_TEST_MODE="skip"; SCOPED_TEST_FILES=(); REFERENCE_TEST_FILES=(); FAST_SEL_ARGS=()
  for tf in "${PREFLIGHT_TEST_FILES[@]}"; do
    if test_needs_build "$tf"; then PREFLIGHT_BUILD_DEFERRED=$(( PREFLIGHT_BUILD_DEFERRED + 1 ))
    else SCOPED_TEST_FILES+=("$tf"); FAST_SEL_ARGS+=(--file "$tf"); fi
  done
  if [[ "$PREFLIGHT_TEST_MODE" == "scoped" && ${#SCOPED_TEST_FILES[@]} -gt 0 ]] && fast_selection_runnable; then
    FAST_TEST_MODE="scoped"
  elif [[ "$PREFLIGHT_TEST_MODE" == "scoped" ]]; then
    PREFLIGHT_TEST_REASON+="; no runnable suite after build-consumer/quarantine/tier exclusion"
    SCOPED_TEST_FILES=(); FAST_SEL_ARGS=()
  fi
elif [[ "$SCOPE_MODE" =~ ^(scripts-only|graph)$ && "$FAST_TEST_MODE" == "scoped" ]]; then
  if ! fast_selection_runnable; then
    echo "worker-gate: no runnable scoped suites or invalid inventory; running the complete fast test suite"
    FAST_TEST_MODE=full
    REFERENCE_TEST_FILES=()
    FAST_SEL_ARGS=()
  fi
fi
# Coordinator-balanced shard (remote-sharded-gate.mts): run exactly its explicit file list.
if [[ -n "$SHARD_FILES_CSV" ]]; then
  IFS=, read -r -a SCOPED_TEST_FILES <<<"$SHARD_FILES_CSV"
  FAST_TEST_MODE=scoped; FAST_SEL_ARGS=()
  for tf in "${SCOPED_TEST_FILES[@]}"; do FAST_SEL_ARGS+=(--file "$tf"); done
fi
# Test-shard role: only its fast-test shard; the lead / check shard owns static/trailer/tsc/unwired/prod-deps. The
# check-only role runs every check and no suite (worker-gate-roles.sh).
SKIP_WHY=""; FAST_SKIP_WHY=""
(( GATE_RUNS_CHECKS == 1 )) || { RUN_TSC=0; RUN_UNWIRED=0; RUN_STRICT_SCOPE=0; SKIP_WHY="$GATE_ROLE_SKIP_WHY"; }
[[ "$GATE_ROLE" != tests ]] || [[ "$FAST_TEST_MODE" == "full" || -n "$SHARD_FILES_CSV" ]] || FAST_TEST_MODE="skip"
(( GATE_RUNS_TESTS == 1 )) || { FAST_TEST_MODE="skip"; FAST_SKIP_WHY="$GATE_ROLE_SKIP_WHY"; }

gate_t0="$(date +%s)"
fail=0
step() { printf '\n== %s\n' "$1"; }

# Phase report rows: `status<TAB>seconds<TAB>label<TAB>log`. FAIL / ABORTED / KILLED / INFRA are failures. Gate exit:
# 1 on any real failure (fail=1); else 75 (EX_TEMPFAIL, re-gate) on an INFRA fault or a fail-fast victim; else 0.
GATE_INFRA=0; GATE_SECONDARY=0
PHASE_ROWS=()
phase_secs() {
  local tf="$1" a b
  [[ -n "$tf" && -s "$tf" ]] || { echo "-"; return 0; }
  read -r a b <"$tf" || { echo "-"; return 0; }
  a="${a//[.,]/}"; b="${b//[.,]/}"
  [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || { echo "-"; return 0; }
  local d=$(( 10#$b - 10#$a ))
  (( d >= 0 )) || d=0
  printf '%d.%d' $(( d / 1000000 )) $(( (d / 100000) % 10 ))
}
phase_record() {
  local status="$1" label="$2" log="${3:-}" tf="${4:-}"
  PHASE_ROWS+=("${status}"$'\t'"$(phase_secs "$tf")"$'\t'"${label}"$'\t'"${log}")
}
# Phase lines: FAILED_PHASES= names only real FAIL rows (empty when none failed: the line still marks a failed gate),
# then ABORTED_PHASES= (fail-fast victims) and INFRA_PHASES= (KILLED / INFRA, no verdict) when non-empty, right after
# it (merge-gate-phases.mts `parseFailedPhases` reads all three). Tails: FAIL / KILLED / INFRA rows, never ABORTED.
phase_summary() {
  local row status secs label log failed=() n_fail="" n_aborted="" n_infra=""
  step "phase summary"
  for row in "${PHASE_ROWS[@]}"; do
    IFS=$'\t' read -r status secs label log <<<"$row"
    printf '  %-8s %7ss  %s\n' "$status" "$secs" "$label"
    case "$status" in
      FAIL) n_fail+="${n_fail:+; }${label}"; failed+=("$row");;
      ABORTED) n_aborted+="${n_aborted:+; }${label}";;
      KILLED|INFRA) n_infra+="${n_infra:+; }${label}"; failed+=("$row");;
    esac
  done
  [[ -n "$n_fail$n_aborted$n_infra" ]] || return 0
  echo "worker-gate: FAILED_PHASES=${n_fail}"
  [[ -z "$n_aborted" ]] || echo "worker-gate: ABORTED_PHASES=${n_aborted}"
  [[ -z "$n_infra" ]] || echo "worker-gate: INFRA_PHASES=${n_infra}"
  for row in "${failed[@]}"; do
    IFS=$'\t' read -r status secs label log <<<"$row"
    [[ -n "$log" && -s "$log" ]] || continue
    printf -- '-- %s %s (last 12 log lines)\n' "$status" "$label"
    grep -v -E '^[[:space:]]*$' "$log" | tail -n 12 | cut -c1-240 | sed 's/^/   | /'
  done
}

step "gate scope"
echo "mode=${SCOPE_MODE} (${SCOPE_REASON})"
case "$SCOPE_MODE" in
  docs-only) echo "worker-gate: FAST_LANE=docs-only (files=$CHANGED_FILE_COUNT)";;
  scripts-only) echo "worker-gate: FAST_LANE=$( (( TESTS_ONLY == 1 )) && echo tests || echo scripts)-only" \
    "(files=$CHANGED_FILE_COUNT, tests=${#SCOPED_TEST_FILES[@]})"
    (( ${#REFERENCE_TEST_FILES[@]} == 0 )) || echo "worker-gate: SCRIPT_REFERENCE_TESTS=${#REFERENCE_TEST_FILES[@]}" \
      "(suites reaching a changed script by import/spawn/path): ${REFERENCE_TEST_FILES[*]}";;
  graph) echo "worker-gate: FAST_LANE=graph (files=$CHANGED_FILE_COUNT, tests=${#SCOPED_TEST_FILES[@]}/${FAST_TEST_TOTAL};" \
    "${SCOPE_REASON})";;
  full) if [[ -n "$SHARD_FILES_CSV" ]]; then
      # The sharded-gate coordinator decided the lane once on the merged tree; this shard runs its explicit list.
      echo "worker-gate: FAST_LANE=coordinator-shard (tests=${#SCOPED_TEST_FILES[@]}; lane in the merge gate log)"
    else echo "worker-gate: FAST_LANE=full (${SCOPE_REASON})"; fi;;
esac
echo "worker-gate: GRAPH_CACHE lookups=${#GRAPH_CACHE_LINES[@]}"
(( ${#GRAPH_CACHE_LINES[@]} == 0 )) || printf '%s\n' "${GRAPH_CACHE_LINES[@]}"
echo "parallelism: cpus=${GATE_CPUS} mem=${GATE_MEM_MB}MB ci=${GATE_CI} low_cpu=${GATE_LOW_CPU} fast_jobs=${GATE_FAST_JOBS:-auto} (${GATE_FAST_JOBS_SOURCE}) tsc_heap=${GATE_TSC_HEAP_MB:-inherit}MB (${GATE_TSC_HEAP_SOURCE})"
[[ -z "$GATE_SHARD" ]] || gate_role_banner
if (( PREFLIGHT == 1 )); then
  echo "preflight=1 (static + trailer + tsc + unwired + affected fast suites; vite build skipped; NOT a merge gate)"
  [[ "$UNWIRED_POLICY" == strict ]] || echo "worker-gate: UNWIRED_POLICY ${UNWIRED_POLICY}"
  echo "worker-gate: PREFLIGHT_TESTS=${PREFLIGHT_TEST_MODE} run=${#SCOPED_TEST_FILES[@]}" \
    "deferred=$(( PREFLIGHT_DEFERRED_COUNT + PREFLIGHT_BUILD_DEFERRED )) (budget ${PREFLIGHT_DEFERRED_COUNT}," \
    "build-consumer ${PREFLIGHT_BUILD_DEFERRED}) — ${PREFLIGHT_TEST_REASON}"
fi

# GATE-SCRATCH-ROOT: scratch root inside a foreign git work tree (stray $HOME/.git) = infra fault (exit 75, no verdict).
SCRATCH_TOP="$(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_CEILING_DIRECTORIES git -C "$KOVO_TMPDIR" rev-parse --show-toplevel 2>/dev/null)"
if [[ -n "$SCRATCH_TOP" && "$(realpath -- "$SCRATCH_TOP")" != "$(realpath -- "$ROOT")" ]]; then
  echo "worker-gate: INFRA_FAULT setup: gate scratch root $KOVO_TMPDIR is inside foreign git work tree $SCRATCH_TOP" \
    "(gate checkout $ROOT); suites needing a non-repo dir would fail and be blamed. Move $SCRATCH_TOP/.git aside." >&2
  exit 75
fi
GATE_LOG_DIR="$(mktemp -d "$KOVO_TMPDIR/kovo-worker-gate-XXXXXX")" || exit 2
# GATE-HOST-ISOLATION: per-gate-run suite state root (removed with GATE_LOG_DIR). run-fast-tests.sh gives every suite
# child a fresh dir under it for KOVO_STATE_DIR and each state override env; the gate's own bookkeeping keeps the host's.
export KOVO_SUITE_STATE_ROOT="$GATE_LOG_DIR/suite-state"

# Every background check runs in its OWN process group (`set -m` while forking) so fail-fast can
# kill a whole subtree (run-fast-tests.sh -> node --test -> suites) with one `kill -- -<pgid>`.
# Completion is signalled by an rc file (never by zombie-prone `kill -0` alone).
BG_PGIDS=()
BG_LAST_PID=""
bg_launch() {
  local log="$1" rcf="$2"; shift 2
  set -m
  # `<rcf>.t` (start/end EPOCHREALTIME) is written BEFORE the rc file, so a visible rc always has timing.
  ( set +m; _t0="$EPOCHREALTIME"
    if "$@" >"$log" 2>&1; then _rc=0; else _rc=$?; fi
    printf '%s %s\n' "$_t0" "$EPOCHREALTIME" >"${rcf}.t"; echo "$_rc" >"$rcf" ) </dev/null &
  BG_LAST_PID=$!
  set +m
  BG_PGIDS+=("$BG_LAST_PID")
}
# SIGTERM the process group, then escalate to SIGKILL if anything in it survives a short grace
# (a test runner that traps/ignores TERM must never outlive the gate or keep CPUs busy).
KILL_GROUP_GRACE_DS="${KOVO_GATE_KILL_GRACE_DS:-30}"
kill_group() {
  local pgid="$1" i
  [[ -n "$pgid" ]] || return 0
  kill -TERM -- "-$pgid" 2>/dev/null || kill -TERM "$pgid" 2>/dev/null || return 0
  for ((i = 0; i < KILL_GROUP_GRACE_DS; i++)); do
    kill -0 -- "-$pgid" 2>/dev/null || kill -0 "$pgid" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL -- "-$pgid" 2>/dev/null || kill -KILL "$pgid" 2>/dev/null || true
}
gate_kill_all() {
  local pgid
  for pgid in "${BG_PGIDS[@]}"; do
    kill -0 "$pgid" 2>/dev/null && kill_group "$pgid"
  done
  return 0
}
# A background prebuild still running at exit (signal / early exit) leaves a partial, unstamped build/: drop it.
prebuild_abandon() {
  [[ "${PREBUILD_STATE:-none}" != running ]] || ! declare -F build_reuse_abandon >/dev/null || build_reuse_abandon
}
trap 'gate_kill_all; prebuild_abandon; rm -rf "$GATE_LOG_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Independent check-mode scans run even for narrow diffs and report in registry order.
static_check_fork() {
  local key="static-$1"
  local -a spec
  IFS=$'\t' read -r -a spec <<<"${STATIC_SPECS[$1]}"
  bg_launch "$GATE_LOG_DIR/$key.log" "$GATE_LOG_DIR/$key.rc" "${spec[@]:1}"
  watch_check "$key" "${STATIC_LABELS[$1]}" "$BG_LAST_PID" "$GATE_LOG_DIR/$key.rc"
}
static_checks_launch() {
  local i
  static_checks_declare
  ! declare -F gate_memo_drop_static >/dev/null || gate_memo_drop_static # C12: exact-tree memo hits drop out
  # Fixture mini-repos that ship only worker-gate.sh fork every entry (no lanes lib / runner).
  if declare -F static_lanes_launch >/dev/null; then static_lanes_launch; return; fi
  for i in "${!STATIC_SPECS[@]}"; do static_check_fork "$i"; done
}
# Static-lane rc -> PASS / FAIL / INFRA / ABORTED via the shared gateVerdict rc table (merge-gate-phases.mts static-rc).
# INFRA (75, timeout, signal, spawn fault, CRASHED lane) and fail-fast ABORTED never blame the branch (gate exit 75).
static_lane_statuses() {
  local rc; local -a pre=()
  for rc in "$@"; do case "$rc" in 0) pre+=(PASS);; ABORTED) pre+=(ABORTED);; *) pre+=('?');; esac; done
  STATIC_STATUS=("${pre[@]}")
  [[ " ${pre[*]} " == *" ? "* ]] && fixture_ships scripts/lib/merge-gate-phases.mts || { STATIC_STATUS=("${pre[@]//\?/FAIL}"); return 0; }
  mapfile -t STATIC_STATUS < <(node scripts/lib/merge-gate-phases.mts static-rc "$@")
  (( ${#STATIC_STATUS[@]} == $# )) && return 0
  echo "worker-gate: static-lane rc classifier failed (rcs: $*); every non-zero lane counts as FAIL" >&2
  STATIC_STATUS=("${pre[@]//\?/FAIL}")
}
static_checks_report() {
  local i rc rcf static_failed=0 static_passed=0
  local -a rcs=()
  (( GATE_RUNS_CHECKS == 1 )) || { step "static checks"; echo "SKIPPED (${SKIP_WHY})"; }
  (( GATE_RUNS_CHECKS == 1 )) || { phase_record SKIPPED "static checks (${SKIP_WHY})"; return 0; }
  for i in "${!STATIC_LABELS[@]}"; do rcs+=("${CHK_RC[static-$i]:-ABORTED}"); done
  # A shared-parse lane check with no rc of its own takes its lane runner's rc (1 = FAIL; 2 / 75 = no verdict, INFRA).
  # A lane that exited 0 yet left a check without an rc broke the runner contract: FAIL (rc 1), never PASS.
  for i in "${!rcs[@]}"; do
    rcf="$GATE_LOG_DIR/static-lane-${STATIC_LANE_OF[i]:-none}.rc"
    [[ "${rcs[i]}" == CRASHED && -s "$rcf" ]] || continue
    rcs[i]="$(<"$rcf")"
    [[ "${rcs[i]}" != 0 ]] || { rcs[i]=1; echo "worker-gate: static lane exited 0 without an rc for ${STATIC_LABELS[i]}" >&2; }
  done
  static_lane_statuses "${rcs[@]}"
  for i in "${!STATIC_LABELS[@]}"; do
    rc="${rcs[i]}"
    rcf="$GATE_LOG_DIR/static-$i.rc"
    step "${STATIC_LABELS[$i]}"
    [[ -f "$GATE_LOG_DIR/static-$i.log" ]] && cat "$GATE_LOG_DIR/static-$i.log"
    case "${STATIC_STATUS[i]}" in
      PASS) static_passed=$(( static_passed + 1 )); continue;;
      ABORTED)
        echo "ABORTED (fail-fast): ${STATIC_LABELS[$i]} did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON}); re-run after fixing it" >&2
        GATE_SECONDARY=1;;
      INFRA)
        echo "INFRA_FAULT: ${STATIC_LABELS[$i]} (exit $rc): infrastructure fault (timeout/signal/crash), no verdict" >&2
        GATE_INFRA=1;;
      *)
        echo "FAILED: ${STATIC_LABELS[$i]} (exit $rc)" >&2
        fail=1; STATIC_STATUS[i]=FAIL;;
    esac
    [[ "${STATIC_STATUS[i]}" == FAIL && -f "$GATE_LOG_DIR/static-$i.log" ]] || ! declare -F static_lane_diagnose >/dev/null \
      || static_lane_diagnose "$i"
    static_failed=1
    phase_record "${STATIC_STATUS[i]}" "static: ${STATIC_LABELS[$i]}" "$GATE_LOG_DIR/static-$i.log" "$rcf.t"
  done
  if (( static_failed == 0 )); then
    phase_record PASS "static checks (${static_passed}/${#STATIC_LABELS[@]})"
  fi
}

# Scoped (narrow) runs only prebuild when a scoped suite actually consumes the bundle; narrow
# non-code diffs (FAST_TEST_MODE=skip) and `--preflight` never run `vite build`.
scoped_needs_build() {
  local tf
  for tf in "${SCOPED_TEST_FILES[@]}"; do
    if test_needs_build "$tf"; then return 0; fi
  done
  return 1
}
if (( GATE_SKIP_PREBUILD == 1 )); then
  NEED_PREBUILD=0
  step "prebuild"; echo "SKIPPED (KOVO_GATE_SKIP_PREBUILD=1: build consumers run on gate shard 1)"
  phase_record SKIPPED "prebuild (build consumers routed to gate shard 1)"
elif [[ "$FAST_TEST_MODE" == "full" || "$GATE_ROLE" == checks ]] \
  || { [[ "$FAST_TEST_MODE" == "scoped" ]] && scoped_needs_build; }; then
  NEED_PREBUILD=1 # the check-only role still builds: check-prod-deps scans build/server/** exactly as on a lead
else
  NEED_PREBUILD=0
fi
# Prebuild overlap: when build/ is missing, `vite build` runs in the BACKGROUND (own process group)
# alongside tsc, static checks, and every fast suite that does not consume build/. Only
# check-prod-deps and the build-consumer suites (`test_needs_build`) are held back until it finishes,
# so they see exactly the complete bundle they saw when the build blocked everything upfront.
# 2-box pool runs (KOVO_FAST_TESTS_POOL) keep the blocking prebuild: pool sharding is unscoped-only.
PREBUILD_BG=0
PREBUILD_STATE="none"   # none | running | done
PREBUILD_RC=""
PREBUILD_PID=""
PREBUILD_T0=0
# Warm slots keep build/: reuse it only when its build-input stamp matches this checkout, else wipe it (any role that
# builds or runs checks: check-prod-deps scans build/server whenever it exists). A reused bundle records a 0s span.
if [[ -f scripts/lib/gate-build-reuse.sh ]]; then
  source scripts/lib/gate-build-reuse.sh; build_reuse_gate "$NEED_PREBUILD" "$GATE_RUNS_CHECKS"
fi
if declare -F build_reuse_span >/dev/null && build_reuse_span "$NEED_PREBUILD" "$GATE_LOG_DIR/prebuild-reuse.t"; then
  phase_record PASS "prebuild reuse" "" "$GATE_LOG_DIR/prebuild-reuse.t"
elif (( NEED_PREBUILD == 1 )) && [[ -f package.json && -x node_modules/.bin/vite ]] \
  && [[ ! -f build/server/server.js || ! -d build/client ]]; then
  if [[ "${KOVO_FAST_TESTS_POOL:-0}" == "1" || "${KOVO_FAST_TESTS_POOL:-}" == "true" ]]; then
    step "prebuild (build/ missing; blocking for --pool)"
    if npm run build >"$GATE_LOG_DIR/build.log" 2>&1; then
      echo "PASS: npm run build"
      ! declare -F build_reuse_stamp >/dev/null || build_reuse_stamp
    else
      tail -20 "$GATE_LOG_DIR/build.log"
      echo "WARN: npm run build failed; UI suites will report it" >&2
    fi
  else
    step "prebuild (build/ missing; background)"
    PREBUILD_BG=1
    PREBUILD_STATE="running"
    PREBUILD_T0="$(date +%s)"
    bg_launch "$GATE_LOG_DIR/build.log" "$GATE_LOG_DIR/build.rc" npm run build
    PREBUILD_PID=$BG_LAST_PID
    echo "started: npm run build (pgid ${PREBUILD_PID}); check-prod-deps + build-consumer suites wait for it"
  fi
fi

# 2. Run typecheck (seeded incremental `tsc`), unwired-export ratchet (`check-unwired.ts`),
#    and fast behavioral suites in parallel (alongside the static checks above) according to the
#    resolved scope plan (stays <60s; never runs Playwright/Docker/dogfood).
TSC_CACHE_DIR="${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}"
# The one typecheck path: base-keyed cache + bootstrap seeds + `.kovo/tsc.tsbuildinfo` transport stamp + CI's tsc budget (--gate).
TSC_HELPER="$(dirname -- "$GATE_SELF")/lib/incremental-tsc.mts"
# shellcheck source=lib/gate-strict-scope.sh
[[ -f scripts/lib/gate-strict-scope.sh ]] && source scripts/lib/gate-strict-scope.sh
# shellcheck source=lib/gate-tsc-stats.sh
[[ -f scripts/lib/gate-tsc-stats.sh ]] && source scripts/lib/gate-tsc-stats.sh
[[ -f scripts/lib/gate-static.sh ]] && source scripts/lib/gate-static.sh # shellcheck source=lib/gate-static.sh
if [[ -n "$SHARD_BATCH_TOKEN" ]] && ! source scripts/lib/gate-shard-stream.sh; then
  echo "worker-gate: --shard-batches needs scripts/lib/gate-shard-stream.sh (missing / unreadable)" >&2; exit 2
fi

run_typecheck_incremental() {
  # Apply the heap override to tsc's process group only.
  [[ -z "$GATE_TSC_HEAP_MB" ]] || export NODE_OPTIONS="${NODE_OPTIONS:+${NODE_OPTIONS} }--max-old-space-size=${GATE_TSC_HEAP_MB}"
  # Fail closed: a gate script copied without its helper must not pass the typecheck phase.
  [[ -f "$TSC_HELPER" ]] || { echo "typecheck: missing ${TSC_HELPER}" >&2; return 2; }
  psi_burst tsc node "$TSC_HELPER" --gate
}

tsc_pid=""
unwired_pid=""
fast_pid=""
FAILFAST_GRACE_S="${KOVO_GATE_FAILFAST_GRACE_S:-8}"
FAILFAST_REASON=""
FAST_KILLED=0
# Build-consumer suites never launched because fail-fast killed the prebuild. Distinct from
# FAST_KILLED so a still-running early `fast` group is still killed by the supervisor (BH7-05).
FAST_LATE_SKIPPED=0
declare -A CHK_RC=() CHK_PID=() CHK_RCFILE=() CHK_LABEL=()
CHK_KEYS=()
watch_check() {
  local key="$1" label="$2" pid="$3" rcf="$4"
  CHK_KEYS+=("$key")
  CHK_LABEL[$key]="$label"
  CHK_PID[$key]="$pid"
  CHK_RCFILE[$key]="$rcf"
}

# A synchronous wiring-invariant failure above is already a static failure: do not even start
# the fast suites (fail-fast), but still run every other static check so all issues are printed.
(( fail != 0 )) && FAILFAST_REASON="wiring invariant"

# C12 check memo (scripts/lib/gate-check-memo.sh): shard 1 skips only a check with an exact (tree[, base], toolchain) PASS.
if [[ -f scripts/lib/gate-check-memo.sh ]]; then source scripts/lib/gate-check-memo.sh; gate_memo_consult; fi
if (( RUN_TSC == 1 )); then
  bg_launch "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc" run_typecheck_incremental
  tsc_pid=$BG_LAST_PID
  watch_check tsc "typecheck" "$tsc_pid" "$GATE_LOG_DIR/tsc.rc"
fi

if (( RUN_UNWIRED == 1 )); then
  bg_launch "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc" "${UNWIRED_CMD[@]}"
  unwired_pid=$BG_LAST_PID
  watch_check unwired "$UNWIRED_LABEL" "$unwired_pid" "$GATE_LOG_DIR/unwired.rc"
fi

# Fast-suite plan: one run launched now (`fast`), plus — only while a background prebuild is in
# flight — a second run of the build-consumer suites launched the moment the build finishes
# (`fast-late`, see `prebuild_harvest`). Without a background prebuild everything runs in `fast`.
FAST_LATE_ARGS=()
fast_late_pid=""
FAST_NOW_ARGS=("${FAST_SEL_ARGS[@]}")
FAST_RUN_NOW=0
FAST_RUN_LATE=0
[[ "$FAST_TEST_MODE" == "full" ]] || [[ "$FAST_TEST_MODE" == "scoped" && ${#SCOPED_TEST_FILES[@]} -gt 0 ]] && FAST_RUN_NOW=1

# Partition the selected suites into build consumers (late) and everything else (now). A full
# run first takes the whole-corpus inventory (`--check-only --shard 1/1`): that pass performs the
# same quarantine validation + orphan/accounting checks as an unscoped run, which the two
# `--files-from` runs would otherwise skip. Any inventory failure falls back to the unsplit run,
# simply launched after the build (it then reports the inventory errors itself).
fast_partition_for_prebuild() {
  local list="$GATE_LOG_DIR/fast-selected.files" tf
  local early="$GATE_LOG_DIR/fast-now.files" late="$GATE_LOG_DIR/fast-late.files"
  if [[ "$FAST_TEST_MODE" == "full" ]]; then
    bash scripts/run-fast-tests.sh --check-only --json --shard "${GATE_SHARD:-1/1}" --quarantine tests/QUARANTINE.json \
      >"$GATE_LOG_DIR/fast-inventory.json" 2>"$GATE_LOG_DIR/fast-inventory.err" || return 1
    node -e '
      const j = JSON.parse(require("node:fs").readFileSync(process.argv[1], "utf8"))
      if (!j || j.ok !== true || !Array.isArray(j.shardFiles) || j.shardFiles.length === 0) process.exit(1)
      process.stdout.write(j.shardFiles.join("\n") + "\n")
    ' "$GATE_LOG_DIR/fast-inventory.json" >"$list" 2>>"$GATE_LOG_DIR/fast-inventory.err" || return 1
  else
    printf '%s\n' "${SCOPED_TEST_FILES[@]}" >"$list"
  fi
  : >"$early"
  : >"$late"
  while IFS= read -r tf; do
    [[ -n "$tf" ]] || continue
    if test_needs_build "$tf"; then echo "$tf" >>"$late"; else echo "$tf" >>"$early"; fi
  done <"$list"
  FAST_RUN_NOW=0
  FAST_NOW_ARGS=()
  if [[ -s "$early" ]]; then FAST_RUN_NOW=1; FAST_NOW_ARGS=(--files-from "$early"); fi
  if [[ -s "$late" ]]; then FAST_RUN_LATE=1; FAST_LATE_ARGS=(--files-from "$late"); fi
  echo "fast suites: $(wc -l <"$early") start now, $(wc -l <"$late") build consumer(s) wait for the background prebuild"
}

if [[ -n "$FAILFAST_REASON" && "$FAST_TEST_MODE" != "skip" ]]; then
  FAST_KILLED=1
  FAST_RUN_NOW=0
elif (( FAST_RUN_NOW == 1 && PREBUILD_BG == 1 )); then
  step "fast-suite split (background prebuild)"
  if ! fast_partition_for_prebuild; then
    echo "WARN: fast-suite inventory failed; running the unsplit fast suites after the prebuild" >&2
    FAST_RUN_NOW=0
    FAST_RUN_LATE=1
    FAST_LATE_ARGS=("${FAST_SEL_ARGS[@]}")
  fi
fi
# Streamed shard (--shard-batches): scripts/lib/gate-shard-stream.sh (tail-batch pull + WANT-marker relay).
if [[ -n "$SHARD_BATCH_TOKEN" ]] && (( FAST_KILLED == 0 )); then shard_stream_arm; fi
if (( FAST_RUN_NOW == 1 )); then
  bg_launch "$GATE_LOG_DIR/fast.log" "$GATE_LOG_DIR/fast.rc" psi_burst fast-tests "${FAST_CMD[@]}" "${FAST_NOW_ARGS[@]}"
  fast_pid=$BG_LAST_PID
fi

# Background-prebuild supervisor hook (called from the fail-fast loop below). On completion (pass
# or fail — a failed build stays a WARN, exactly like the blocking prebuild) it launches the
# deferred check-prod-deps check and the build-consumer suites. On fail-fast it kills the build and
# removes its completion sentinel so the next gate run rebuilds instead of trusting a partial bundle.
prebuild_harvest() {
  [[ "$PREBUILD_STATE" == "running" ]] || return 0
  if [[ -n "$FAILFAST_REASON" ]]; then
    kill_group "$PREBUILD_PID"
    wait "$PREBUILD_PID" 2>/dev/null || true
    PREBUILD_STATE="done"
    PREBUILD_RC="KILLED"
    [[ -L build ]] || rm -rf -- build # partial + unstamped: the next gate rebuilds cleanly
    if (( FAST_RUN_LATE == 1 )); then FAST_LATE_SKIPPED=1; fi
    return 0
  fi
  [[ ! -s "$GATE_LOG_DIR/build.rc" ]] && kill -0 "$PREBUILD_PID" 2>/dev/null && return 0
  wait "$PREBUILD_PID" 2>/dev/null || true
  if [[ -s "$GATE_LOG_DIR/build.rc" ]]; then PREBUILD_RC="$(<"$GATE_LOG_DIR/build.rc")"; else PREBUILD_RC="125"; fi
  [[ "$PREBUILD_RC" != 0 ]] || ! declare -F build_reuse_stamp >/dev/null || build_reuse_stamp
  PREBUILD_STATE="done"
  PREBUILD_DONE_S="$(date +%s)"
  (( GATE_RUNS_CHECKS == 0 )) || bg_launch "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc" "${PROD_DEPS_CMD[@]}"
  (( GATE_RUNS_CHECKS == 0 )) || watch_check prod-deps "$PROD_DEPS_LABEL" "$BG_LAST_PID" "$GATE_LOG_DIR/prod-deps.rc"
  (( FAST_RUN_LATE == 0 )) || FAST_LATE_PENDING=1
  fast_late_launch
  pending=1
}
# The build-consumer run starts once the prebuild is done; a streamed shard's (it also pulls tail batches) waits for
# the early run too, so a shard claims tail work only after its own head finished.
FAST_LATE_PENDING=0
fast_late_launch() {
  (( FAST_LATE_PENDING == 1 )) || return 0
  if [[ -n "$FAILFAST_REASON" ]]; then FAST_LATE_PENDING=0; FAST_LATE_SKIPPED=1; return 0; fi
  [[ -n "$SHARD_BATCH_TOKEN" && -n "$fast_pid" && ! -s "$GATE_LOG_DIR/fast.rc" ]] && kill -0 "$fast_pid" 2>/dev/null \
    && return 0
  FAST_LATE_PENDING=0
  bg_launch "$GATE_LOG_DIR/fast-late.log" "$GATE_LOG_DIR/fast-late.rc" \
    psi_burst fast-tests "${FAST_CMD[@]}" "${FAST_LATE_ARGS[@]}"
  fast_late_pid=$BG_LAST_PID
}

# Static checks start after the fast suites so the longest (LPT-first) suites claim CPUs at t=0.
(( GATE_RUNS_CHECKS == 0 )) || static_checks_launch
# C31 W2 scoped strict typecheck: own background job beside tsc (scripts/lib/gate-strict-scope.sh).
if (( GATE_RUNS_CHECKS == 1 && RUN_STRICT_SCOPE == 1 )) && [[ "$SCOPE_MODE" != "docs-only" && -f scripts/lib/gate-strict-scope.sh ]]; then
  strict_scope_launch "$tsc_pid"
elif (( GATE_RUNS_CHECKS == 1 && RUN_STRICT_SCOPE == 0 )) && [[ "$SCOPE_MODE" != "docs-only" ]]; then
  phase_record SKIPPED "strict-scope typecheck ratchet (tests/**-only diff outside tsconfig.strict/scripts includes)"
fi

# Fail-fast supervisor: poll rc files; on the first static/tsc/unwired failure kill the fast-suite
# process group at once, give sibling checks FAILFAST_GRACE_S to report, then abort stragglers.
# Preflight has no suites to kill and waits for every check (complete feedback, <=15s).
now_ms() { local t="${EPOCHREALTIME//[.,]/}"; echo "${t:0:${#t}-3}"; }
failfast_t0=""
[[ -n "$FAILFAST_REASON" ]] && failfast_t0="$(now_ms)"
while :; do
  pending=0
  for key in "${CHK_KEYS[@]}"; do
    [[ -n "${CHK_RC[$key]:-}" ]] && continue
    rcf="${CHK_RCFILE[$key]}"
    if [[ -s "$rcf" ]] || ! kill -0 "${CHK_PID[$key]}" 2>/dev/null; then
      kill -0 "${CHK_PID[$key]}" 2>/dev/null || wait "${CHK_PID[$key]}" 2>/dev/null || true # never block on a live lane
      # Died without writing its rc (lane crash / OOM / in-process timeout): CRASHED, not a fail-fast ABORTED victim.
      if [[ -s "$rcf" ]]; then CHK_RC[$key]="$(<"$rcf")"; else CHK_RC[$key]="CRASHED"; fi
      # A deferred (preflight WARN) unwired failure is no failure: it must not fail-fast-kill anything into a victim.
      if [[ "${CHK_RC[$key]}" != "0" && -z "$FAILFAST_REASON" ]] \
        && ! [[ "$key" == unwired && "$UNWIRED_POLICY" == deferred && "${CHK_RC[$key]}" != CRASHED ]]; then
        FAILFAST_REASON="${CHK_LABEL[$key]}"
        failfast_t0="$(now_ms)"
      fi
    else
      pending=1
    fi
  done
  prebuild_harvest
  fast_late_launch

  fast_alive=0
  fast_alive_pgids=()
  if [[ -n "$fast_pid" && ! -s "$GATE_LOG_DIR/fast.rc" ]] && kill -0 "$fast_pid" 2>/dev/null; then
    fast_alive=1
    fast_alive_pgids+=("$fast_pid")
  fi
  if [[ -n "$fast_late_pid" && ! -s "$GATE_LOG_DIR/fast-late.rc" ]] && kill -0 "$fast_late_pid" 2>/dev/null; then
    fast_alive=1
    fast_alive_pgids+=("$fast_late_pid")
  fi
  if [[ -n "$FAILFAST_REASON" && $fast_alive -eq 1 && $FAST_KILLED -eq 0 ]] && (( PREFLIGHT == 0 )); then
    echo "worker-gate: FAIL-FAST — '${FAILFAST_REASON}' failed; killing fast suites (pgid ${fast_alive_pgids[*]})" >&2
    for pgid in "${fast_alive_pgids[@]}"; do kill_group "$pgid"; done
    FAST_KILLED=1
    fast_alive=0
  fi

  (( pending == 0 && fast_alive == 0 && FAST_LATE_PENDING == 0 )) && [[ "$PREBUILD_STATE" != "running" ]] && break
  if (( pending == 1 && PREFLIGHT == 0 )) && [[ -n "$FAILFAST_REASON" ]] \
    && (( $(now_ms) - failfast_t0 >= FAILFAST_GRACE_S * 1000 )); then
    for key in "${CHK_KEYS[@]}"; do
      [[ -z "${CHK_RC[$key]:-}" && ! -s "${CHK_RCFILE[$key]}" ]] && kill_group "${CHK_PID[$key]}"
    done
    for key in "${CHK_KEYS[@]}"; do
      [[ -n "${CHK_RC[$key]:-}" ]] && continue
      wait "${CHK_PID[$key]}" 2>/dev/null || true
      if [[ -s "${CHK_RCFILE[$key]}" ]]; then CHK_RC[$key]="$(<"${CHK_RCFILE[$key]}")"; else CHK_RC[$key]="ABORTED"; fi
    done
    continue
  fi
  sleep 0.1
done

# Phase rc token (<n> | ABORTED | CRASHED) -> PASS / FAIL / INFRA / ABORTED via the shared gateVerdict rc table (QA 12c462955,
# aa7824a8a: merge-gate-phases.mts phase-rc, GATE_PHASE_EXITS): 1 and 2 (tsc's type-error exit) are FAIL; 75, 124, 126/127,
# > 128 and CRASHED (no rc) are INFRA (gate exit 75, never blame).
# Like static_lane_statuses, a non-zero exit the classifier cannot classify (it is part of the tree under test) is FAIL.
phase_status() {
  local s
  case "$1" in 0) echo PASS; return;; ABORTED) echo ABORTED; return;; esac
  s="$(node scripts/lib/merge-gate-phases.mts phase-rc "$1")" && [[ "$s" =~ ^(PASS|FAIL|INFRA|ABORTED)$ ]] && { echo "$s"; return; }
  echo "worker-gate: phase rc classifier failed (rc $1); the non-zero phase counts as FAIL" >&2; echo FAIL
}
# phase_verdict <label> <log> <t> <what> <rc-token>...: report the worst token (FAIL > INFRA > ABORTED > PASS); 0 iff PASS.
# Only FAIL blames (fail=1); INFRA / ABORTED re-gate (exit 75). Guarded by tests/merge-shell-verdict-guard.test.ts.
phase_verdict() {
  local label="$1" log="$2" tf="$3" what="$4" status=PASS tok s; shift 4
  for tok in "$@"; do
    s="$(phase_status "$tok")"
    case "$status:$s" in FAIL:*|INFRA:PASS|INFRA:ABORTED|ABORTED:PASS|*:PASS) ;; *) status="$s";; esac
  done
  case "$status" in
    PASS) phase_record PASS "$label" "" "$tf"; return 0;;
    ABORTED) GATE_SECONDARY=1
      echo "ABORTED (fail-fast): ${what} did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2;;
    INFRA) GATE_INFRA=1; echo "INFRA_FAULT: ${what} (exit $*): infrastructure fault (timeout/signal/crash), no verdict" >&2;;
    *) status=FAIL; fail=1; echo "FAILED: ${what}" >&2;;
  esac
  phase_record "$status" "$label" "$log" "$tf"; return 1
}
# A run that left no rc file died without a verdict (CRASHED -> INFRA). The fast phase is the worse of its two runs.
rc_token() { if [[ -s "$1" ]]; then echo "$(<"$1")"; else echo CRASHED; fi; }
FAST_TOKENS=()
[[ -z "$fast_pid" ]] || { wait "$fast_pid" 2>/dev/null; FAST_TOKENS+=("$(rc_token "$GATE_LOG_DIR/fast.rc")"); }
[[ -z "$fast_late_pid" ]] || { wait "$fast_late_pid" 2>/dev/null; FAST_TOKENS+=("$(rc_token "$GATE_LOG_DIR/fast-late.rc")"); }
fast_phase_t="$GATE_LOG_DIR/fast.rc.t"
[[ -z "$SHARD_BATCH_TOKEN" ]] || shard_stream_finish # relay stop + head..tail fast-phase span

if (( PREBUILD_BG == 1 )); then
  step "prebuild (background npm run build)"
  if [[ "$PREBUILD_RC" == "0" ]]; then
    echo "PASS: npm run build (background, finished $(( ${PREBUILD_DONE_S:-$(date +%s)} - PREBUILD_T0 ))s after start)"
    phase_record PASS "prebuild (background npm run build)" "" "$GATE_LOG_DIR/build.rc.t"
  elif [[ "$PREBUILD_RC" == "KILLED" ]]; then
    echo "prebuild: KILLED (fail-fast after '${FAILFAST_REASON}' failed; partial build/ invalidated)" >&2
    phase_record STOPPED "prebuild (background npm run build; killed by fail-fast)"
  else
    tail -20 "$GATE_LOG_DIR/build.log"
    echo "WARN: npm run build failed; UI suites will report it" >&2
    phase_record WARN "prebuild (background npm run build)" "" "$GATE_LOG_DIR/build.rc.t"
  fi
fi

static_checks_report
(( GATE_RUNS_CHECKS == 0 )) || [[ ! -f scripts/lib/gate-strict-scope.sh ]] || strict_scope_report

# check-prod-deps deferred behind the background prebuild (registered via watch_check on launch).
if (( PREBUILD_BG == 1 && GATE_RUNS_CHECKS == 1 )); then
  prod_deps_rc="${CHK_RC[prod-deps]:-ABORTED}"
  step "$PROD_DEPS_LABEL"
  [[ -f "$GATE_LOG_DIR/prod-deps.log" ]] && cat "$GATE_LOG_DIR/prod-deps.log"
  phase_verdict "$PROD_DEPS_LABEL" "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc.t" \
    "${PROD_DEPS_LABEL} (deferred until the background prebuild finished)" "$prod_deps_rc" || true
fi

step "typecheck"
if (( RUN_TSC == 0 )); then
  echo "typecheck: SKIPPED (${SKIP_WHY:-narrow non-TS diff: ${CHANGED_FILE_COUNT} files})"
  phase_record SKIPPED "typecheck"
else
  ! declare -F tsc_stats_split >/dev/null || tsc_stats_split "$GATE_LOG_DIR/tsc.log"
  cat "$GATE_LOG_DIR/tsc.log"
  ! phase_verdict typecheck "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc.t" \
    "typecheck (tsc --noEmit + check-tsc-budget.ts ceilings)" "${CHK_RC[tsc]:-ABORTED}" || echo "PASS: typecheck"
fi

step "unwired-export / cycle ratchet"
if (( RUN_UNWIRED == 0 )); then
  echo "unwired-export ratchet: SKIPPED (${SKIP_WHY:-narrow diff does not touch src/, scripts/, or worker/})"
  phase_record SKIPPED "unwired-export ratchet"
else
  cat "$GATE_LOG_DIR/unwired.log"
  # Only a FAIL verdict is deferred: an infra fault named no verdict to defer (it re-gates).
  if [[ "$UNWIRED_POLICY" == deferred && "$(phase_status "${CHK_RC[unwired]:-ABORTED}")" == FAIL ]]; then
    echo "DEFERRED: unwired-export ratchet failed; cutover preflight defers it to --promote-main's strict gate" >&2
    phase_record WARN "unwired-export ratchet (deferred to --promote-main)" "$GATE_LOG_DIR/unwired.log" \
      "$GATE_LOG_DIR/unwired.rc.t"
  else
    phase_verdict "unwired-export ratchet" "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc.t" \
      "unwired-export ratchet (node scripts/check-unwired.ts)" "${CHK_RC[unwired]:-ABORTED}" || true
  fi
fi
! declare -F gate_memo_record >/dev/null || gate_memo_record # C12: record this run's exact PASSes

# --preflight only (never a merge gate): the affected-suite selector named its own `error` mode; no child exit is read.
preflight_selection_failed() {
  echo "FAILED: preflight affected-suite selection: ${PREFLIGHT_TEST_REASON}" >&2
  fail=1; phase_record FAIL "preflight affected-suite selection (${PREFLIGHT_TEST_REASON})"
}
step "fast behavioral suites + quarantine/orphan gate"
if (( PREFLIGHT == 1 )) && [[ "$PREFLIGHT_TEST_MODE" == "error" ]]; then
  preflight_selection_failed
elif (( PREFLIGHT == 1 )) && [[ "$FAST_TEST_MODE" == "skip" ]]; then
  echo "fast-tests: SKIPPED (--preflight: ${PREFLIGHT_TEST_REASON}; merge-stream.sh runs the full set on the merged tree)"
  phase_record SKIPPED "fast behavioral suites (--preflight: no affected runnable suite)"
elif [[ "$FAST_TEST_MODE" == "skip" ]]; then
  echo "fast-tests: SKIPPED (${FAST_SKIP_WHY:-${SKIP_WHY:-narrow non-code diff}})"
  phase_record SKIPPED "fast behavioral suites (${FAST_SKIP_WHY:-${SKIP_WHY:-narrow non-code diff}})"
elif (( FAST_KILLED == 1 || FAST_LATE_SKIPPED == 1 )); then
  [[ -f "$GATE_LOG_DIR/fast.log" ]] && tail -5 "$GATE_LOG_DIR/fast.log"
  echo "fast-tests: KILLED (fail-fast after '${FAILFAST_REASON}' failed; fix the static failure and re-run)" >&2
  # A fast run that FINISHED red (a FAIL verdict) before the kill is a real failure, never a fail-fast victim.
  _red=""
  for _run in fast-late fast; do
    [[ -s "$GATE_LOG_DIR/$_run.rc" && "$(phase_status "$(<"$GATE_LOG_DIR/$_run.rc")")" == FAIL ]] && _red="$_run"
  done
  if [[ -n "$_red" ]]; then
    phase_verdict "fast behavioral suites / quarantine / orphan check" "$GATE_LOG_DIR/$_red.log" "$fast_phase_t" \
      "fast behavioral suites (finished red before the fail-fast kill)" "$(<"$GATE_LOG_DIR/$_red.rc")" || true
  else GATE_SECONDARY=1; phase_record KILLED "fast behavioral suites (fail-fast after '${FAILFAST_REASON}')"; fi
else
  [[ -f "$GATE_LOG_DIR/fast.log" ]] && cat "$GATE_LOG_DIR/fast.log"
  # fast-late.log exists only when the build-consumer run started (never fixture_ships: it is always true outside
  # fixture repos, and a missing-file cat splits the next GATE_FILE_MS / GATE_FILE_CPU_MS record mid-line).
  if [[ -f "$GATE_LOG_DIR/fast-late.log" ]]; then
    printf '\n-- build-consumer suites (after background prebuild)\n'
    cat "$GATE_LOG_DIR/fast-late.log"
  fi
  # Failing-phase log for the summary tail: the build-consumer run when it is the one that failed.
  fast_phase_log="$GATE_LOG_DIR/fast.log"
  [[ ! -f "$fast_phase_log" ]] || [[ -n "$fast_late_pid" && "${FAST_TOKENS[-1]}" != 0 ]] \
    && fast_phase_log="$GATE_LOG_DIR/fast-late.log"
  phase_verdict "fast behavioral suites / quarantine / orphan check" "$fast_phase_log" "$fast_phase_t" \
    "fast behavioral suites / quarantine / orphan check" "${FAST_TOKENS[@]}" || true
fi

if (( ${#SLICE_ARGS[@]} > 0 && (fail != 0 || GATE_INFRA == 1 || GATE_SECONDARY == 1) )); then
  step "targeted slice"
  echo "skipped (fail-fast: gate already failed)"
elif (( ${#SLICE_ARGS[@]} > 0 )); then
  step "targeted slice"
  slice_t="$GATE_LOG_DIR/slice.t"
  _st="$EPOCHREALTIME"
  slice_rc=0
  bash scripts/bench-slice.sh "${SLICE_ARGS[@]}" || slice_rc=$?
  printf '%s %s\n' "$_st" "$EPOCHREALTIME" >"$slice_t"
  phase_verdict "targeted slice (bench-slice.sh)" "" "$slice_t" \
    "targeted slice (bench-slice.sh exit ${slice_rc})" "$slice_rc" || true
else
  step "targeted slice"
  echo "skipped (pass --app <app> [--class <class>] to include it)"
fi

# reverify-v5.sh --full under `newgrp docker`. Retried without newgrp ONLY when newgrp itself cannot run (absent,
# or exit 126/127); a real reverify failure under newgrp is final — never re-run hoping for a different verdict.
run_full_release_gate() {
  local rc=127
  if command -v newgrp >/dev/null 2>&1; then newgrp docker -c "cd '$ROOT' && bash docs/reverify-v5.sh --full"; rc=$?; fi
  if (( rc == 126 || rc == 127 )); then
    echo "worker-gate: newgrp unavailable (rc=$rc); running reverify-v5.sh --full with the current groups" >&2
    bash docs/reverify-v5.sh --full; rc=$?
  fi
  return "$rc"
}
if (( FULL == 1 && (fail != 0 || GATE_INFRA == 1 || GATE_SECONDARY == 1) )); then
  step "full release gate"
  echo "skipped (fail-fast: gate already failed)"
elif (( FULL == 1 )); then
  step "full release gate"
  _st="$EPOCHREALTIME"
  full_rc=0
  run_full_release_gate || full_rc=$?
  printf '%s %s\n' "$_st" "$EPOCHREALTIME" >"$GATE_LOG_DIR/full.t"
  phase_verdict "full release gate (reverify-v5.sh --full)" "" "$GATE_LOG_DIR/full.t" \
    "full gate (reverify-v5.sh --full exit ${full_rc})" "$full_rc" || true
fi

phase_summary
if fixture_ships scripts/lib/gate-timing-report.mts; then
  printf '%s\n' "${PHASE_ROWS[@]}" >"$GATE_LOG_DIR/phase-rows.tsv"
  node scripts/lib/gate-timing-report.mts line --rows "$GATE_LOG_DIR/phase-rows.tsv" --total "$FAST_TEST_TOTAL" \
    --fast-log "$GATE_LOG_DIR/fast.log" --fast-log "$GATE_LOG_DIR/fast-late.log" || echo "worker-gate: GATE_TIMING unavailable" >&2
fi

gate_elapsed=$(( $(date +%s) - gate_t0 ))
gate_word=PASS; gate_rc=0
if (( fail != 0 )); then gate_word=FAIL; gate_rc=1
elif (( GATE_INFRA == 1 || GATE_SECONDARY == 1 )); then gate_word=INFRA_FAULT; gate_rc=75 # no verdict: re-gate, never blame
fi
if (( PREFLIGHT == 1 )); then
  printf '\nworker-gate: PREFLIGHT %s (%ss; not a merge gate — merge-stream.sh runs the full gate)\n' "$gate_word" "$gate_elapsed"
else
  printf '\nworker-gate: %s (%ss)\n' "$gate_word" "$gate_elapsed"
fi
exit "$gate_rc"
