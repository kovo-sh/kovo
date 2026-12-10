#!/usr/bin/env bash
# Mandatory pre-handoff behavioral merge gate (`cq-3-merge-gate`).
# Fast (<60s): typecheck (seeded incremental `tsc`) + v8 contamination lint +
# production-dependency reachability (`check-prod-deps.ts`, `npm ci --omit=dev`) +
# fast static AST boundary check (`check-boundaries-fast.ts`, WS-20 RegExp/egress) +
# contract-change trailer lint + wiring invariants + quarantine/orphan check +
# all non-quarantined fast unit suites in parallel + optional targeted slice.
#
# Path-scoped fast lanes (fail-closed):
#   docs-only: documentation and skill paths run hygiene, format, and review checks.
#   scripts-only: script and test paths run static checks, incremental tsc, and selected suites.
#   tests-only: a scripts-only diff confined to tests/**; additionally skips the strict-scope typecheck job
#     unless a changed file falls under a tsconfig.strict.json / tsconfig.scripts.json include.
#   full: all other diffs, unknown or empty diffs, explicit full requests, and gate shards.
#   The diff includes committed, staged, unstaged, and non-ignored untracked paths.
#
# Usage:
#   scripts/worker-gate.sh [--app <app> --class <class> [--seed N] [--split dev|heldout]]
#   scripts/worker-gate.sh --full        # forces full gate + additionally runs reverify-v5.sh --full
#   scripts/worker-gate.sh --print-plan  # print resolved fast-lane plan JSON and exit 0
#   scripts/worker-gate.sh --print-static-checks  # print the static-check spec TSV and exit 0
#   scripts/worker-gate.sh --print-parallelism    # print the resolved CPU/RAM/job/heap plan JSON and exit 0
#   scripts/worker-gate.sh --preflight   # worker pre-handoff mode: every static/AST/size/contract/
#                                        # verdict-flip/fix-provenance/unwired check + incremental tsc +
#                                        # the nearest affected fast suites within a ~45s wall-clock budget
#                                        # (scripts/lib/preflight-test-select.ts; KOVO_PREFLIGHT_TEST_BUDGET_MS,
#                                        # KOVO_PREFLIGHT_SKIP_TESTS=1 opts out); NO vite build. Never
#                                        # authoritative: merge-stream.sh always runs the full gate.
#   KOVO_GATE_FULL=1 scripts/worker-gate.sh  # forces full fast gate (disables narrow scoping)
#   KOVO_GATE_TSC_CACHE=<file>   # shared incremental typecheck cache
#                                # (default: ${KOVO_TSC_CACHE_DIR:-$HOME/.cache/kovo}/gate-tsc.tsbuildinfo)
#   scripts/worker-gate.sh --shard <k>/<n>   # gate shard: fast-test shard k/n (static/tsc/unwired only on k=1)
#   scripts/worker-gate.sh --sharded-nodes   # 2-node sharded gate (KOVO_GATE_SHARD_NODES=2, remote-sharded-gate.mjs)
#
# Fail-fast (full mode): static checks, tsc, and check-unwired run concurrently with the fast
# suites, each in its own process group. The instant any of them fails, the fast-suite process
# group is killed; sibling static checks get KOVO_GATE_FAILFAST_GRACE_S (default 8s) to finish so
# every static failure is printed, then any still-running check is killed and reported ABORTED.
#
# Resource-aware parallelism (`--print-parallelism` dumps the resolved plan JSON and exits 0): every
# phase above still runs concurrently. On low-CPU hosts (`nproc <= 4`) or under `CI=true|1`, the fast
# suites default to clamp(cpus - max(1, cpus/4), 2, 24) jobs (and <= 1 job per ~1.5 GiB RAM) unless
# KOVO_FAST_TEST_JOBS is set, so tsc + static checks + the suites never starve 2-vCPU runners. The typecheck gets a V8 heap of
# clamp(60% RAM, 4096, 8192) MB unless NODE_OPTIONS already sets --max-old-space-size: a default ~2 GB
# heap OOM-crashes tsc on this repo, which looked like a type error. Overrides: KOVO_GATE_CPUS,
# KOVO_GATE_MEM_MB, KOVO_TSC_HEAP_MB.
#
# Phase report: every phase (each static check, typecheck, unwired, prod-deps, fast suites, slice, full
# gate) gets a row in the final `== phase summary` table (status + wall-clock seconds). On failure the
# gate prints `worker-gate: FAILED_PHASES=<label>; ...` plus the last lines of each failing phase's
# log right before the final `worker-gate: PASS|FAIL (Ns)` line.
#
# Gate slice: outside CI (and not --preflight/--print-*), the gate re-execs ONCE inside a systemd user scope in
# `kovo-gates.slice` (node-role caps from scripts/lib/worker-memcap.mjs; sentinel KOVO_GATE_SLICED=1 opts out).
# No usable `systemd-run --user` -> one `gate slice unavailable (<reason>); running unsliced` stderr line.
#
# A branch must not be handed off unless this exits 0.
set -uo pipefail

# Scratch (GATE_LOG_DIR, tsx /tmp/tsx-*, test mkdtemp dirs) lives on $HOME, never the inode-capped /tmp
# tmpfs (parallel worktree/test runs exhausted its 1M inodes -> ENOSPC). Mirrors scripts/lib/kovo-tmpdir.mjs.
KOVO_TMPDIR="${KOVO_TMPDIR:-$HOME/.cache/kovo/tmp}"
mkdir -p "$KOVO_TMPDIR" || { echo "worker-gate: cannot create KOVO_TMPDIR=$KOVO_TMPDIR" >&2; exit 2; }
TMPDIR="$KOVO_TMPDIR"
export KOVO_TMPDIR TMPDIR

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
FULL=0
FORCE_FULL_SCOPE="${KOVO_GATE_FULL:-0}"
PRINT_PLAN=0
PRINT_STATIC_CHECKS=0
PRINT_PARALLELISM=0
PREFLIGHT=0
SLICE_ARGS=()
GATE_SHARD=""
SHARD_NODES="${KOVO_GATE_SHARD_NODES:-0}"
ORIG_ARGS=("$@")
GATE_SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || echo "$0")"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --full) FULL=1; FORCE_FULL_SCOPE=1; shift;;
    --preflight) PREFLIGHT=1; shift;;
    --print-plan) PRINT_PLAN=1; shift;;
    --scope=graph) shift;; # Legacy option. A protected path always selects the full lane.
    --scope) [[ "${2:-}" == "graph" ]] || { echo "worker-gate: --scope only supports 'graph'" >&2; exit 2; }; shift 2;;
    --app|--class|--seed|--split) SLICE_ARGS+=("$1" "${2:?}"); shift 2;;
    --print-static-checks) PRINT_STATIC_CHECKS=1; shift;;
    --print-parallelism) PRINT_PARALLELISM=1; shift;;
    --shard) GATE_SHARD="${2:?--shard requires <k>/<n>}"; shift 2;;
    --sharded-nodes) SHARD_NODES=2; shift;;
    -h|--help) sed -n '2,/^set -uo pipefail/p' "$0" | sed '$d'; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

if (( PREFLIGHT == 1 )) && (( FULL == 1 || ${#SLICE_ARGS[@]} > 0 )); then
  echo "worker-gate: --preflight cannot be combined with --full or a targeted slice" >&2
  exit 2
fi
SHARD_K=1
if [[ -n "$GATE_SHARD" ]]; then
  [[ "$GATE_SHARD" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] && (( BASH_REMATCH[1] <= BASH_REMATCH[2] )) \
    && (( PREFLIGHT == 0 && FULL == 0 && ${#SLICE_ARGS[@]} == 0 )) \
    || { echo "worker-gate: --shard needs <k>/<n> (1 <= k <= n) and no --preflight/--full/slice" >&2; exit 2; }
  SHARD_K="${BASH_REMATCH[1]}"
fi

cd "$ROOT"

# Static/AST/trailer check registry: the single authoritative list (`label<TAB>node<TAB>script<TAB>args`).
# `static_checks_launch` runs each declared check in its own process group.
# `--print-static-checks` exposes the same registry to the standalone runner.
STATIC_LABELS=()
STATIC_SPECS=()
PROD_DEPS_LABEL="production dependency reachability (npm ci --omit=dev)"
PROD_DEPS_CMD=(node scripts/check-prod-deps.ts)
static_check() {
  local label="$1"; shift
  local IFS=$'\t'
  STATIC_LABELS+=("$label")
  STATIC_SPECS+=("${label}"$'\t'"$*")
}
doc_hygiene_checks_declare() {
  if [[ -f scripts/check-agents-md-size.ts && -f AGENTS.md ]]; then
    static_check "AGENTS.md 22 KB size cap" node scripts/check-agents-md-size.ts
  fi
  if [[ -f scripts/check-skill-read-limits.ts && -d .agents/skills ]]; then
    static_check "skill docs read_file single-read limit (46,080 B / 800 lines)" node scripts/check-skill-read-limits.ts
  fi
  if [[ -f scripts/check-agent-docs-tags.ts && -f AGENTS.md && -d .agents ]]; then
    static_check "agent docs historical decision-tag ban" node scripts/check-agent-docs-tags.ts
  fi
}
static_checks_declare() {
  static_check "Neon-only agent docs" node scripts/check-agent-docs-author.mts --base "${KOVO_GATE_BASE_REF-main}"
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
  static_check "clone & safety-primitive dedup ratchet" node scripts/check-clones.ts
  static_check "function growth & file size baseline ratchet" node scripts/check-function-growth.ts --baseline
  static_check "test-shape source-text regex ratchet" node scripts/check-test-shape.ts
  static_check "security-optional & test-seam boundary ratchet" node scripts/check-security-optional.ts
  # SEAM-ADT-AUDIT a (<1s, parser-only): no NEW optional callables / runtime controls on port & seam types.
  # Registered whenever the script exists — a deleted baseline must exit 2, never skip the ratchet.
  if [[ -f scripts/check-port-optionality.mts ]]; then
    static_check "port/seam optionality shrink-only ratchet" node scripts/check-port-optionality.mts
  fi
  static_check "empty-catch lifecycle settlement ratchet" node scripts/check-empty-catch.ts
  static_check "exhaustive union switch lint" node scripts/check-exhaustive.ts
  static_check "kernel purity ratchet (strict verdict-core)" node scripts/check-kernel-purity.ts --strict-verdict-core
  static_check "layer boundary DAG ratchet" node scripts/check-layer-boundaries.ts
  # Compression & flush law (<0.5s, read-only): open-FN quirk ledgers only shrink vs base; :clean / fp- keys never park.
  if [[ -f scripts/check-quirk-ratchet.ts ]]; then
    static_check "monotone open-FN quirk ratchet" node scripts/check-quirk-ratchet.ts --base "${KOVO_GATE_BASE_REF-main}"
  fi
  # EXPERIMENT-HARNESS-ARCH b (<1s, parser-only): src/server/experiments/** structural invariants only (manifest,
  # 1-way fence, no cross-experiment imports, no private kernel imports); count/ageDays/loc are informational.
  if [[ -f scripts/check-experiments.ts ]]; then
    static_check "experiment quarantine guard (structural invariants + inventory)" node scripts/check-experiments.ts
  fi
  static_check "fast static AST boundary check (WS-20 RegExp/egress)" node scripts/check-boundaries-fast.ts
  static_check "v9 no prose-regex & RegExp ratchet" node scripts/check-no-prose-regex.ts
  # Semantic-regex / semantic-wordlist ban + per-file downward-only ratchet + identifier tombstones (<1.5s,
  # parser-only over src/server). Exports main() (in-process runner). Registered only when the tree ships the
  # ratchet (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-no-semantic-regex.ts && -f scripts/semantic-regex-ratchet.json ]]; then
    static_check "semantic-regex & wordlist ban (monotonic ratchet, tombstones)" node scripts/check-no-semantic-regex.ts
  fi
  # Zero-arbitrary-caps AST guard (Council 7, <2s, parser-only over src/server minus kernel/tests): literal
  # `.slice(0, N)` / `.splice(N)` draws, MAX_/DEFAULT_/_CAP/topN count constants outside run-safety-budgets.ts,
  # literal-limit / unpaged store reads, and engine/discovery word-list regexes, under a per-file down-only
  # ratchet (scripts/arbitrary-caps-baseline.json). Exports main() (in-process runner). Registered whenever the
  # script exists — a deleted baseline must exit 2, never skip. With KOVO_GATE_BASE_REF set, the committed baseline
  # must also stay <= the base ref's baseline (a branch cannot raise its own allowance).
  if [[ -f scripts/check-no-arbitrary-caps.ts ]]; then
    static_check "no-arbitrary-caps AST guard (monotone per-file ratchet)" node scripts/check-no-arbitrary-caps.ts
  fi
  # Council #31 nominal-brand anti-cast AST gate (parser-only, shared parse cache): brands from src/shared/brands.ts
  # are produced only in their scripts/brand-registry.json ownerFile (7 cast-escape vectors + down-only as-any /
  # as-unknown-as ratchet in scripts/brand-casts-baseline.json). Exports main(). Registered only when the tree
  # ships the registry (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-brand-casts.ts && -f scripts/brand-registry.json ]]; then
    static_check "nominal brand anti-cast AST gate (7 vectors + escape-cast ratchet)" node scripts/check-brand-casts.ts
  fi
  # C29-LATENCY S6 single-source turn-budget AST check (<100ms, parser-only over src/server/engine): the swarm turn
  # ceiling resolves only through resolveSwarmGlobalTurnCeiling (no primitive calls elsewhere, one option-bag key
  # set incl. maxDurationMs, no ad-hoc maxGlobalTurns/maxTotalTurns). Exports main(). Registered only when the tree
  # ships the canonical resolver file (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-budget-single-source.ts && -f src/server/engine/coding-swarm/turn-ceiling.ts ]]; then
    static_check "single-source turn-budget resolver AST check" node scripts/check-budget-single-source.ts
  fi
  static_check "extension footprint schema check" node scripts/check-extension-footprint.ts --self-check
  # Bug-museum test-signal canary (~2s): injects each escaped-class fault into a scratch tree and
  # requires the finding ledger to flag its expected row (kill rate must stay N/N; baseline green).
  # Exports main() (in-process runner); it spawns ledger children itself. Registered only when the tree
  # ships the ledger runner (synthetic fixture mini-repos copy worker-gate.sh without tests/scenarios/).
  if [[ -f scripts/check-test-signal.ts && -f tests/scenarios/run-ledger.ts ]]; then
    static_check "bug-museum test-signal canary (finding ledger kill rate)" node scripts/check-test-signal.ts
  fi
  # Confirmation-kernel structural ratchet (<1s, hermetic): line length, file bytes, and duplicated
  # is2xx / denied-status helper counts over scripts/kernel-manifest.json never exceed
  # scripts/kernel-guards-baseline.json.
  # Exports main() (in-process runner). Registered only when the tree ships the baseline (synthetic fixture
  # mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-kernel-guards.ts && -f scripts/kernel-guards-baseline.json ]]; then
    static_check "kernel structural guards ratchet (line length, bytes, helper dedup)" node scripts/check-kernel-guards.ts
  fi
  # C8-S1 raw HTTP status-literal scan over kernel-manifest files (<0.5s, TS-AST): reports remaining raw
  # status heuristics that should fold through TypedOutcome; fails closed on an unreadable manifest.
  # Exports main() (in-process runner). Registered only when the tree ships the kernel manifest (synthetic
  # fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-status-literals.ts && -f scripts/kernel-manifest.json ]]; then
    static_check "kernel raw HTTP status-literal scan (TypedOutcome migration)" node scripts/check-status-literals.ts
  fi
  doc_hygiene_checks_declare
  # C8-S6 (<100ms): matrix-sweep actors resolve only through the N-tenant x M-role PrincipalTopologyGraph — no
  # tenant-label literals/preferences, no role-literal actor picks, no local victim resolvers. Exports main().
  # Registered only when the tree ships the topology module (synthetic fixture mini-repos copy worker-gate.sh
  # without it).
  if [[ -f scripts/check-principal-topology.ts && -f src/server/engine/principal-topology.ts ]]; then
    static_check "principal-topology guard (no 2-tenant singleton resolver)" node scripts/check-principal-topology.ts
  fi
  # Plan L3 S5 / M4 seam-reachability guard (<1.5s, parser-only): zero NEW pipeline feature flags (down-only
  # ratchet in scripts/pipeline-flags-baseline.json), CODING_SWARM_TOOLS schemas == dispatchCodingSwarmToolCall cases,
  # every host builtin (kovo-run --prove verdict channel included; retired kovo-http/kovo-prove absent) is dispatched +
  # documented in the bash schema, OPTION7_PI_TOOLS ⊆ CODING_SWARM_TOOLS, no new orphan/phantom skills.
  # Exports main().
  # Registered only when the tree ships the baseline (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-seam-reachability.ts && -f scripts/pipeline-flags-baseline.json ]]; then
    static_check "seam reachability + zero-new-pipeline-flags ratchet" node scripts/check-seam-reachability.ts
  fi
  # C15-1E architecture anti-entropy ratchets (<0.5s, one text pass + 3-file AST over src/server): monotone
  # down-only per-key counts for G2 composition-root constructions, G3 optional DI-bag fields, G4 duplicate
  # tool-name sets, G5 process.env reads / `= process.env` defaults, G7 >=300-char packed lines and engine
  # effective lines (max(lines, ceil(bytes/100))). Exports main(). Registered only when the tree ships the
  # baseline (synthetic fixture mini-repos copy worker-gate.sh without it).
  if [[ -f scripts/check-architecture-ratchets.ts && -f scripts/architecture-ratchets-baseline.json ]]; then
    static_check "architecture anti-entropy ratchets (G2/G3/G4/G5/G7 monotone)" node scripts/check-architecture-ratchets.ts
  fi
  # OXFMT-SETUP step 1 changed-files formatter gate (<0.5s): new + already-canonical changed files must be
  # oxfmt-canonical; legacy files only fail on NEW >140-char packed lines; kernel files are skipped. Exports
  # main(). Registered only when the tree ships the script, config and binary (synthetic fixture mini-repos
  # copy worker-gate.sh without them). No explicit base -> the script's main/origin/main/HEAD~1 fallback.
  if [[ -f scripts/check-oxfmt-changed.mjs && -f .oxfmtrc.json && -x node_modules/.bin/oxfmt ]]; then
    local fmt_base="${KOVO_GATE_BASE_REF:-${KOVO_CONTRACT_BASE:-}}"
    if [[ "${SCOPE_MODE:-full}" == "scripts-only" ]]; then
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs --base "$SCOPE_BASE" --working
    elif [[ -n "$fmt_base" ]]; then
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs --base "$fmt_base"
    else
      static_check "oxfmt changed-files format gate" node scripts/check-oxfmt-changed.mjs
    fi
  fi
  if [[ "${SCOPE_MODE:-full}" == "scripts-only" && ${#SCRIPT_LINT_FILES[@]} -gt 0 ]]; then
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
    static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --base "$contract_base"
  else
    static_check "contract-change trailer lint" node scripts/check-contract-change.ts
    static_check "verdict-flip & gate-repair guard" node scripts/check-verdict-flip.ts
    if [[ "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)" != "main" ]] && git rev-parse --verify main^{commit} >/dev/null 2>&1; then
      static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --base main
    else
      static_check "fix provenance trailer guard" node scripts/check-fix-provenance.ts --head
    fi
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
    GATE_FAST_JOBS=$(( cpus - reserve ))
    (( GATE_FAST_JOBS >= 2 )) || GATE_FAST_JOBS=2
    (( GATE_FAST_JOBS <= 24 )) || GATE_FAST_JOBS=24
    mem_jobs=$(( mem / 1536 ))
    (( mem_jobs >= 1 )) || mem_jobs=1
    (( GATE_FAST_JOBS <= mem_jobs )) || GATE_FAST_JOBS="$mem_jobs"
    GATE_FAST_JOBS_SOURCE="low-cpu-guard"; (( GATE_LOW_CPU == 1 )) || GATE_FAST_JOBS_SOURCE="headless-pool-node"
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
# Re-exec once in kovo-gates.slice (scope mode exec()s, so the gate's exit code propagates unchanged).
if (( PRINT_PLAN == 0 && PREFLIGHT == 0 && PRINT_STATIC_CHECKS == 0 )) && [[ "${KOVO_GATE_SLICED:-0}" != "1" && -z "${CI:-}" ]]; then
  GATE_SLICE_OUT="$(node scripts/lib/worker-memcap.mjs gate-slice-argv)" && mapfile -t GATE_SLICE_ARGV <<<"$GATE_SLICE_OUT" \
    && exec systemd-run --user --scope --quiet --collect "${GATE_SLICE_ARGV[@]}" -- \
      env KOVO_GATE_SLICED=1 bash "$GATE_SELF" "${ORIG_ARGS[@]}"
  echo "worker-gate: gate slice unavailable (${GATE_SLICE_OUT:-probe failed}); running unsliced" >&2
fi
[[ "$GATE_FAST_JOBS_SOURCE" =~ ^(low-cpu-guard|headless-pool-node)$ ]] && export KOVO_FAST_TEST_JOBS="$GATE_FAST_JOBS"

if (( PRINT_STATIC_CHECKS == 1 )); then
  static_checks_declare
  printf '%s\n' "${STATIC_SPECS[@]}"
  exit 0
fi
# 2-node sharded gate: hand the whole run to the orchestrator (it re-invokes this script per shard with
# KOVO_GATE_SHARD_CHILD=1, or once unsharded when fewer than 2 pool nodes are eligible).
if [[ "$SHARD_NODES" == "2" && -z "$GATE_SHARD" && "${KOVO_GATE_SHARD_CHILD:-0}" != "1" && -f scripts/lib/remote-sharded-gate.mjs ]] \
  && (( PRINT_PLAN == 0 && PREFLIGHT == 0 && FULL == 0 && ${#SLICE_ARGS[@]} == 0 )); then
  exec node scripts/lib/remote-sharded-gate.mjs "${ORIG_ARGS[@]}"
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
SCOPED_TEST_FILES=()
MARKDOWN_FILES=()
BRIEF_FILES=()
SCRIPT_LINT_FILES=()
SCOPE_BASE=""
# Preflight affected-suite plan (filled by the plan below; `error` when the plan itself cannot be resolved).
PREFLIGHT_TEST_MODE="error"
PREFLIGHT_TEST_REASON="gate plan unavailable"
PREFLIGHT_TEST_FILES=()
PREFLIGHT_DEFERRED_COUNT=0

if SCOPE_PLAN="$(FORCE_FULL_SCOPE="$FORCE_FULL_SCOPE" PRINT_PLAN="$PRINT_PLAN" PREFLIGHT="$PREFLIGHT" \
  SHARD="$GATE_SHARD" SLICE_COUNT="${#SLICE_ARGS[@]}" node - <<'EOF'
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

async function classify() {
  if (process.env.FORCE_FULL_SCOPE === '1') return full('forced full gate (KOVO_GATE_FULL=1 or --full)');
  if (process.env.SHARD || process.env.SLICE_COUNT !== '0') return full('gate shard or targeted slice requested');
  let baseRef = null;
  let changedFiles = [];
  try {
    const ref = process.env.KOVO_GATE_BASE_REF ?? 'main';
    if (!ref.trim()) return full('empty base ref');
    const base = gitText('rev-parse', '--verify', '--end-of-options', ref + '^{commit}');
    baseRef = gitText('merge-base', '--all', base, 'HEAD');
    if (!/^[0-9a-f]+$/.test(baseRef) || git('ls-files', '-z', '--unmerged').length) return full('ambiguous Git diff');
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
    const codePath = /^(?:src|worker|packages|\.github|\.githooks|benchmarks|public|drizzle|local-lab|dist|build|node_modules)\//;
    const config = /(?:^\.|^Dockerfile|^docker-compose|^tsconfig.*\.json$|\.config\.|\.(?:json[5c]?|ya?ml|toml|ini|cfg|conf)$)/i;
    const classifierFiles = new Set([
      'scripts/worker-gate.sh', 'scripts/gen-kernel-manifest.ts', 'scripts/lib/path-aliases.ts', 'scripts/test-tiers.ts',
      // Full-lane entry points: the dev server and the v5 reverify gate are exercised by many suites at once.
      'scripts/serve.ts', 'docs/reverify-v5.sh',
    ]);
    const protectedPath = changedFiles.find((file) => {
      const entry = stat(file);
      return codePath.test(file) || config.test(basename(file)) || classifierFiles.has(file) ||
        /^tests\/(?:parity|kernel-prop)\//.test(file) || (entry && !entry.isFile());
    });
    if (protectedPath) return full('touches code/config path: ' + protectedPath, baseRef, changedFiles);

    const markdown = (file) => /\.md$/i.test(file);
    const docs = changedFiles.every((file) => /^(?:\.agents|docs)\//.test(file) ||
      (!testsOrScripts(file) && markdown(file)));
    if (!docs && !changedFiles.every(testsOrScripts)) {
      return full('path outside fast-lane allowlists', baseRef, changedFiles);
    }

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
        mode: 'docs-only', runTsc: false, runStrictScope: false, runUnwired: changedFiles.includes('ARCHITECTURE.md'),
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
    const scoped = selected.size > 0 && !unpaired;
    const testsOnly = changedFiles.every((file) => file.startsWith('tests/'));
    return {
      ...full('script and test paths' + (unpaired ? '; no paired suite for ' + unpaired : ''), baseRef, changedFiles),
      mode: 'scripts-only', fastTestMode: scoped ? 'scoped' : 'full', scopedTestFiles: scoped ? [...selected].sort() : [],
      testsOnly, runStrictScope: !testsOnly || strictScopeInputTouched(changedFiles),
      scriptLintFiles: changedFiles.filter((file) => /\.(?:[mc]?[jt]s|[jt]sx)$/.test(file) && stat(file)),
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
  return { ...plan, preflight: selectGatePreflightTests(root, plan.changedFiles, process.env) };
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
    'SCOPED_TEST_FILES=' + array(plan.scopedTestFiles), 'MARKDOWN_FILES=' + array(plan.markdownFiles),
    'BRIEF_FILES=' + array(plan.briefFiles), 'SCRIPT_LINT_FILES=' + array(plan.scriptLintFiles),
  ].join('\n');
}
classify().then(withPreflight).then((plan) => process.stdout.write(render(plan)));
EOF
)"; then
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

# Build-artifact consumers (+ check-prod-deps): suites reading build/server|client or running `npm run build`, and
# every tests/ui/** suite (boots the built server, so a tests/**-only diff still prebuilds on a clean worktree).
test_needs_build() {
  case "$1" in tests/ui/*|tests/ux-*|tests/ui-*|tests/e2e-*) return 0;; esac
  grep -Eq "build/(server|client)|npm run build|['\"]build['\"]" "$1" 2>/dev/null
}
FAST_CMD=(bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json)
FAST_SEL_ARGS=()
if [[ "$FAST_TEST_MODE" == "scoped" ]]; then
  for tf in "${SCOPED_TEST_FILES[@]}"; do FAST_SEL_ARGS+=(--file "$tf"); done
elif [[ -n "$GATE_SHARD" ]]; then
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
  FAST_TEST_MODE="skip"; SCOPED_TEST_FILES=(); FAST_SEL_ARGS=()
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
elif [[ "$SCOPE_MODE" == "scripts-only" && "$FAST_TEST_MODE" == "scoped" ]]; then
  if ! fast_selection_runnable; then
    echo "worker-gate: no runnable scoped suites or invalid inventory; running the complete fast test suite"
    FAST_TEST_MODE=full
    FAST_SEL_ARGS=()
  fi
fi
# Secondary gate shard: only its fast-test shard; shard 1 owns static/trailer/tsc/unwired/prod-deps (+ any scoped set).
SKIP_WHY=""; (( SHARD_K == 1 )) || { RUN_TSC=0; RUN_UNWIRED=0; SKIP_WHY="owned by gate shard 1"; }
(( SHARD_K == 1 )) || [[ "$FAST_TEST_MODE" == "full" ]] || FAST_TEST_MODE="skip"

gate_t0="$(date +%s)"
fail=0
step() { printf '\n== %s\n' "$1"; }
run() { step "$1"; shift; if "$@"; then :; else echo "FAILED: $1" >&2; fail=1; fi; }

# Phase report rows: `status<TAB>seconds<TAB>label<TAB>log`. FAIL / ABORTED / KILLED are failures.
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
phase_summary() {
  local row status secs label log failed=()
  step "phase summary"
  for row in "${PHASE_ROWS[@]}"; do
    IFS=$'\t' read -r status secs label log <<<"$row"
    printf '  %-8s %7ss  %s\n' "$status" "$secs" "$label"
    case "$status" in FAIL|ABORTED|KILLED) failed+=("$row");; esac
  done
  (( ${#failed[@]} > 0 )) || return 0
  local names=""
  for row in "${failed[@]}"; do
    IFS=$'\t' read -r status secs label log <<<"$row"
    names+="${names:+; }${label}"
  done
  echo "worker-gate: FAILED_PHASES=${names}"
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
    "(files=$CHANGED_FILE_COUNT, tests=${#SCOPED_TEST_FILES[@]})";;
  full) echo "worker-gate: FAST_LANE=full";;
esac
echo "parallelism: cpus=${GATE_CPUS} mem=${GATE_MEM_MB}MB ci=${GATE_CI} low_cpu=${GATE_LOW_CPU} fast_jobs=${GATE_FAST_JOBS:-auto} (${GATE_FAST_JOBS_SOURCE}) tsc_heap=${GATE_TSC_HEAP_MB:-inherit}MB (${GATE_TSC_HEAP_SOURCE})"
[[ -z "$GATE_SHARD" ]] || echo "worker-gate shard: ${GATE_SHARD} (static/tsc/unwired run only on shard 1)"
if (( PREFLIGHT == 1 )); then
  echo "preflight=1 (static + trailer + tsc + unwired + affected fast suites; vite build skipped; NOT a merge gate)"
  echo "worker-gate: PREFLIGHT_TESTS=${PREFLIGHT_TEST_MODE} run=${#SCOPED_TEST_FILES[@]}" \
    "deferred=$(( PREFLIGHT_DEFERRED_COUNT + PREFLIGHT_BUILD_DEFERRED )) (budget ${PREFLIGHT_DEFERRED_COUNT}," \
    "build-consumer ${PREFLIGHT_BUILD_DEFERRED}) — ${PREFLIGHT_TEST_REASON}"
fi

GATE_LOG_ROOT="$HOME/.cache/kovo/tmp"
mkdir -p "$GATE_LOG_ROOT" && GATE_LOG_DIR="$(mktemp -d "$GATE_LOG_ROOT/kovo-worker-gate-XXXXXX")" || exit 2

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
trap 'gate_kill_all; rm -rf "$GATE_LOG_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Independent check-mode scans run even for narrow diffs and report in registry order.
static_checks_launch() {
  local i key
  local -a spec
  static_checks_declare
  for i in "${!STATIC_SPECS[@]}"; do
    key="static-$i"
    IFS=$'\t' read -r -a spec <<<"${STATIC_SPECS[$i]}"
    bg_launch "$GATE_LOG_DIR/$key.log" "$GATE_LOG_DIR/$key.rc" "${spec[@]:1}"
    watch_check "$key" "${STATIC_LABELS[$i]}" "$BG_LAST_PID" "$GATE_LOG_DIR/$key.rc"
  done
}
static_checks_report() {
  local i rc rcf static_failed=0 static_passed=0
  (( SHARD_K == 1 )) || { step "static checks"; echo "SKIPPED (${SKIP_WHY})"; }
  (( SHARD_K == 1 )) || { phase_record SKIPPED "static checks (${SKIP_WHY})"; return 0; }
  for i in "${!STATIC_LABELS[@]}"; do
    rc="${CHK_RC[static-$i]:-ABORTED}"
    rcf="$GATE_LOG_DIR/static-$i.rc"
    step "${STATIC_LABELS[$i]}"
    [[ -f "$GATE_LOG_DIR/static-$i.log" ]] && cat "$GATE_LOG_DIR/static-$i.log"
    if [[ "$rc" == "ABORTED" ]]; then
      echo "ABORTED (fail-fast): ${STATIC_LABELS[$i]} did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON}); re-run after fixing it" >&2
      fail=1
      static_failed=1
      phase_record ABORTED "static: ${STATIC_LABELS[$i]}" "$GATE_LOG_DIR/static-$i.log" "$rcf.t"
    elif (( $(rc_num "$rc") != 0 )); then
      echo "FAILED: ${STATIC_LABELS[$i]} (exit $rc)" >&2
      fail=1
      static_failed=1
      phase_record FAIL "static: ${STATIC_LABELS[$i]}" "$GATE_LOG_DIR/static-$i.log" "$rcf.t"
    else
      static_passed=$(( static_passed + 1 ))
    fi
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
if [[ "$FAST_TEST_MODE" == "full" ]] || { [[ "$FAST_TEST_MODE" == "scoped" ]] && scoped_needs_build; }; then
  NEED_PREBUILD=1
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
if (( NEED_PREBUILD == 1 )) && [[ -f package.json && -x node_modules/.bin/vite ]] \
  && [[ ! -f build/server/server.js || ! -d build/client ]]; then
  if [[ "${KOVO_FAST_TESTS_POOL:-0}" == "1" || "${KOVO_FAST_TESTS_POOL:-}" == "true" ]]; then
    step "prebuild (build/ missing; blocking for --pool)"
    if npm run build >"$GATE_LOG_DIR/build.log" 2>&1; then
      echo "PASS: npm run build"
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
TSC_CACHE_FILE="${KOVO_TSC_CACHE_FILE:-${TSC_CACHE_DIR}/main.tsbuildinfo}"
TSC_GATE_CACHE_FILE="${KOVO_GATE_TSC_CACHE:-${TSC_CACHE_DIR}/gate-tsc.tsbuildinfo}"
TSC_LOCAL_BUILDINFO="${ROOT}/.kovo/tsc.tsbuildinfo"
TSC_INCREMENTAL="${KOVO_TSC_INCREMENTAL:-1}"
TSC_SEEDED=0
TSC_PREPARE_RC=0
# shellcheck source=lib/gate-strict-scope.sh
[[ -f scripts/lib/gate-strict-scope.sh ]] && source scripts/lib/gate-strict-scope.sh

# A usable incremental buildinfo: valid JSON with a TS `version` and a NON-EMPTY `fileNames`.
tsc_buildinfo_valid() {
  [[ -s "$1" ]] || return 1
  node -e '
    const fs = require("node:fs");
    const d = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    if (!d || typeof d !== "object" || !Array.isArray(d.fileNames) || d.fileNames.length === 0
        || typeof d.version !== "string" || d.version.length === 0) process.exit(1);
  ' "$1" 2>/dev/null
}
# An exact HEAD stamp beats any seed. For the legacy seed we can also compare ancestor stamps.
tsc_local_warm() {
  local l s
  l="$(head -n1 "${TSC_LOCAL_BUILDINFO}.sha" 2>/dev/null)" || return 1
  [[ "$l" =~ ^[0-9a-f]{40}$ ]] && tsc_buildinfo_valid "$TSC_LOCAL_BUILDINFO" || return 1
  [[ "$l" != "$(git rev-parse --verify HEAD 2>/dev/null)" ]] || return 0
  [[ -n "${1:-}" ]] || return 1
  s="$(head -n1 "$1.sha" 2>/dev/null)" || return 1
  [[ "$s" =~ ^[0-9a-f]{40}$ ]] || return 1
  git merge-base --is-ancestor "$l" HEAD 2>/dev/null && git merge-base --is-ancestor "$s" "$l" 2>/dev/null
}
tsc_should_seed() {
  [[ -f "$TSC_CACHE_FILE" ]] && [[ ! -f "$TSC_LOCAL_BUILDINFO" || "$TSC_CACHE_FILE" -nt "$TSC_LOCAL_BUILDINFO" ]] \
    && ! tsc_local_warm "$TSC_CACHE_FILE"
}
# Rebase dependency paths when worktrees share node_modules at different relative depths.
tsc_seed_buildinfo() {
  node - "$ROOT" "$1" "$TSC_LOCAL_BUILDINFO" <<'EOF' 2>/dev/null
const fs = require('node:fs');
const path = require('node:path');
const [rootDir, seedFile, localFile] = process.argv.slice(2);
const raw = fs.readFileSync(seedFile, 'utf8');
const data = JSON.parse(raw);
if (!data || typeof data !== 'object' || !Array.isArray(data.fileNames) || data.fileNames.length === 0
    || typeof data.version !== 'string' || data.version.length === 0) {
  process.exit(1);
}
const localDir = path.dirname(localFile);
const toPosix = (p) => p.split(path.sep).join('/');
const nmPath = path.join(rootDir, 'node_modules');
const wnmPath = path.join(rootDir, 'worker', 'node_modules');
const nmRel = fs.existsSync(nmPath) ? toPosix(path.relative(localDir, fs.realpathSync(nmPath))) : null;
const wnmRel = fs.existsSync(wnmPath) ? toPosix(path.relative(localDir, fs.realpathSync(wnmPath))) : null;
if (nmRel || wnmRel) {
  data.fileNames = data.fileNames.map((entry) => {
    if (typeof entry !== 'string') return entry;
    if (wnmRel) {
      const wm = entry.match(/^(?:\.\.\/)+(?:.*?\/)?worker\/node_modules(\/.*)$/);
      if (wm) return `${wnmRel}${wm[1]}`;
    }
    if (nmRel) {
      const nm = entry.match(/^(?:\.\.\/)+(?:.*?\/)?node_modules(\/.*)$/);
      if (nm) return `${nmRel}${nm[1]}`;
    }
    return entry;
  });
}
const tmpFile = `${localFile}.tmp.${process.pid}`;
fs.writeFileSync(tmpFile, JSON.stringify(data));
fs.renameSync(tmpFile, localFile);
EOF
}

tsc_clear_buildinfo() {
  rm -f -- "$TSC_LOCAL_BUILDINFO" "${TSC_LOCAL_BUILDINFO}.sha"
}

# Read shared seeds before launching fast suites, some of which spawn gates of their own.
# Seed chain: the gate cache (every green gate on this host), else the main seed (merge-stream.sh /
# merge-batch.mjs promote the landed tip's buildinfo). A stale/corrupt seed falls through to the next one;
# with none usable, a rejected gate cache runs cold and an invalid local buildinfo is cleared.
tsc_prepare_buildinfo() {
  mkdir -p .kovo || return
  if tsc_local_warm; then return 0; fi
  local gate_rejected=0
  if [[ -f "$TSC_GATE_CACHE_FILE" ]]; then
    if tsc_seed_buildinfo "$TSC_GATE_CACHE_FILE"; then
      TSC_SEEDED=1
      rm -f -- "${TSC_LOCAL_BUILDINFO}.sha"
      return 0
    fi
    gate_rejected=1
    echo "typecheck: gate cache rejected (stale/corrupt); trying the main seed" >&2
    tsc_clear_buildinfo
  fi
  if (( gate_rejected == 1 )) && [[ -f "$TSC_CACHE_FILE" ]] || tsc_should_seed; then
    if tsc_seed_buildinfo "$TSC_CACHE_FILE"; then
      TSC_SEEDED=1
      rm -f -- "${TSC_LOCAL_BUILDINFO}.sha"
      return 0
    fi
  fi
  (( gate_rejected == 0 )) || echo "typecheck: no usable tsc seed; running cold" >&2
  [[ ! -e "$TSC_LOCAL_BUILDINFO" ]] || tsc_buildinfo_valid "$TSC_LOCAL_BUILDINFO" || tsc_clear_buildinfo
}

run_typecheck_incremental() {
  (( TSC_PREPARE_RC == 0 )) || return "$TSC_PREPARE_RC"
  # Apply the heap override to tsc's process group only.
  [[ -z "$GATE_TSC_HEAP_MB" ]] || export NODE_OPTIONS="${NODE_OPTIONS:+${NODE_OPTIONS} }--max-old-space-size=${GATE_TSC_HEAP_MB}"
  if [[ "$TSC_INCREMENTAL" == "0" ]]; then
    npm run check
    return $?
  fi
  local warm=0 rc
  local -a tsc=(node_modules/.bin/tsc)
  [[ -x "${tsc[0]}" ]] || tsc=(npx tsc)
  tsc+=(--noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo --pretty false)
  [[ ! -f "$TSC_LOCAL_BUILDINFO" ]] || warm=1
  if "${tsc[@]}"; then return 0; else rc=$?; fi
  (( warm == 1 )) || return "$rc"
  # bg_launch captures both compiler streams here before invoking this function.
  if grep -Eq 'error TS[0-9]+:' "$GATE_LOG_DIR/tsc.log"; then return "$rc"; fi
  echo "typecheck: incremental run exited $rc; retrying once with a cold cache" >&2
  tsc_clear_buildinfo && "${tsc[@]}"
}

tsc_publish_buildinfo() {
  local cache="$1" tmp="$1.tmp.$$"
  mkdir -p -- "$(dirname -- "$cache")" && cp -- "$TSC_LOCAL_BUILDINFO" "$tmp" && mv -fT -- "$tmp" "$cache" && return 0
  rm -f -- "$tmp"
  return 1
}

tsc_pid=""
unwired_pid=""
fast_pid=""
tsc_rc=0
unwired_rc=0
fast_rc=0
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

if (( RUN_TSC == 1 )); then
  if [[ "$TSC_INCREMENTAL" != "0" ]]; then tsc_prepare_buildinfo || TSC_PREPARE_RC=$?; fi
  bg_launch "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc" run_typecheck_incremental
  tsc_pid=$BG_LAST_PID
  watch_check tsc "typecheck" "$tsc_pid" "$GATE_LOG_DIR/tsc.rc"
fi

if (( RUN_UNWIRED == 1 )); then
  bg_launch "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc" node scripts/check-unwired.ts
  unwired_pid=$BG_LAST_PID
  watch_check unwired "unwired-export ratchet" "$unwired_pid" "$GATE_LOG_DIR/unwired.rc"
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
if (( FAST_RUN_NOW == 1 )); then
  bg_launch "$GATE_LOG_DIR/fast.log" "$GATE_LOG_DIR/fast.rc" "${FAST_CMD[@]}" "${FAST_NOW_ARGS[@]}"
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
    [[ -L build ]] || rm -f -- build/server/server.js
    if (( FAST_RUN_LATE == 1 )); then FAST_LATE_SKIPPED=1; fi
    return 0
  fi
  [[ ! -s "$GATE_LOG_DIR/build.rc" ]] && kill -0 "$PREBUILD_PID" 2>/dev/null && return 0
  wait "$PREBUILD_PID" 2>/dev/null || true
  if [[ -s "$GATE_LOG_DIR/build.rc" ]]; then PREBUILD_RC="$(<"$GATE_LOG_DIR/build.rc")"; else PREBUILD_RC="125"; fi
  PREBUILD_STATE="done"
  PREBUILD_DONE_S="$(date +%s)"
  (( SHARD_K > 1 )) || bg_launch "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc" "${PROD_DEPS_CMD[@]}"
  (( SHARD_K > 1 )) || watch_check prod-deps "$PROD_DEPS_LABEL" "$BG_LAST_PID" "$GATE_LOG_DIR/prod-deps.rc"
  if (( FAST_RUN_LATE == 1 )); then
    bg_launch "$GATE_LOG_DIR/fast-late.log" "$GATE_LOG_DIR/fast-late.rc" "${FAST_CMD[@]}" "${FAST_LATE_ARGS[@]}"
    fast_late_pid=$BG_LAST_PID
  fi
  pending=1
}

# Static checks start after the fast suites so the longest (LPT-first) suites claim CPUs at t=0.
(( SHARD_K > 1 )) || static_checks_launch
# C31 W2 scoped strict typecheck: own background job beside tsc (scripts/lib/gate-strict-scope.sh).
if (( SHARD_K == 1 && RUN_STRICT_SCOPE == 1 )) && [[ "$SCOPE_MODE" != "docs-only" && -f scripts/lib/gate-strict-scope.sh ]]; then
  strict_scope_launch "$tsc_pid"
elif (( SHARD_K == 1 && RUN_STRICT_SCOPE == 0 )) && [[ "$SCOPE_MODE" != "docs-only" ]]; then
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
      wait "${CHK_PID[$key]}" 2>/dev/null || true
      if [[ -s "$rcf" ]]; then CHK_RC[$key]="$(<"$rcf")"; else CHK_RC[$key]="ABORTED"; fi
      if [[ "${CHK_RC[$key]}" != "0" && -z "$FAILFAST_REASON" ]]; then
        FAILFAST_REASON="${CHK_LABEL[$key]}"
        failfast_t0="$(now_ms)"
      fi
    else
      pending=1
    fi
  done
  prebuild_harvest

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

  (( pending == 0 && fast_alive == 0 )) && [[ "$PREBUILD_STATE" != "running" ]] && break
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

if [[ -n "$fast_pid" ]]; then
  wait "$fast_pid" 2>/dev/null || true
  if [[ -s "$GATE_LOG_DIR/fast.rc" ]]; then fast_rc="$(<"$GATE_LOG_DIR/fast.rc")"; else fast_rc=143; fi
fi
# Normalise rc strings: anything non-numeric (ABORTED) is a failure, never an arithmetic 0.
rc_num() { if [[ "$1" =~ ^[0-9]+$ ]]; then echo "$1"; else echo 125; fi; }
fast_rc="$(rc_num "$fast_rc")"
if [[ -n "$fast_late_pid" ]]; then
  wait "$fast_late_pid" 2>/dev/null || true
  fast_late_rc=143
  if [[ -s "$GATE_LOG_DIR/fast-late.rc" ]]; then fast_late_rc="$(rc_num "$(<"$GATE_LOG_DIR/fast-late.rc")")"; fi
  if (( fast_rc == 0 )); then fast_rc="$fast_late_rc"; fi
fi
if [[ -n "$tsc_pid" ]]; then tsc_rc="$(rc_num "${CHK_RC[tsc]:-ABORTED}")"; fi
if [[ -n "$unwired_pid" ]]; then unwired_rc="$(rc_num "${CHK_RC[unwired]:-ABORTED}")"; fi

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
(( SHARD_K > 1 )) || [[ ! -f scripts/lib/gate-strict-scope.sh ]] || strict_scope_report

# check-prod-deps deferred behind the background prebuild (registered via watch_check on launch).
if (( PREBUILD_BG == 1 && SHARD_K == 1 )); then
  prod_deps_rc="${CHK_RC[prod-deps]:-ABORTED}"
  step "$PROD_DEPS_LABEL"
  [[ -f "$GATE_LOG_DIR/prod-deps.log" ]] && cat "$GATE_LOG_DIR/prod-deps.log"
  if [[ "$prod_deps_rc" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): ${PROD_DEPS_LABEL} (deferred until the background prebuild finished) did not run to completion after the first failure (${FAILFAST_REASON}); re-run after fixing it" >&2
    fail=1
    phase_record ABORTED "$PROD_DEPS_LABEL" "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc.t"
  elif (( $(rc_num "$prod_deps_rc") != 0 )); then
    echo "FAILED: ${PROD_DEPS_LABEL}" >&2
    fail=1
    phase_record FAIL "$PROD_DEPS_LABEL" "$GATE_LOG_DIR/prod-deps.log" "$GATE_LOG_DIR/prod-deps.rc.t"
  else
    phase_record PASS "$PROD_DEPS_LABEL" "" "$GATE_LOG_DIR/prod-deps.rc.t"
  fi
fi

step "typecheck"
if (( RUN_TSC == 0 )); then
  echo "typecheck: SKIPPED (${SKIP_WHY:-narrow non-TS diff: ${CHANGED_FILE_COUNT} files})"
  phase_record SKIPPED "typecheck"
else
  cat "$GATE_LOG_DIR/tsc.log"
  if [[ "${CHK_RC[tsc]:-}" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): typecheck did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2
    fail=1
    phase_record ABORTED "typecheck" "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc.t"
  elif (( tsc_rc != 0 )); then
    echo "FAILED: typecheck (tsc --noEmit --incremental)" >&2
    fail=1
    phase_record FAIL "typecheck" "$GATE_LOG_DIR/tsc.log" "$GATE_LOG_DIR/tsc.rc.t"
  else
    phase_record PASS "typecheck" "" "$GATE_LOG_DIR/tsc.rc.t"
    if [[ "$TSC_INCREMENTAL" != "0" ]]; then
      echo "PASS: typecheck (incremental${TSC_SEEDED:+, seeded=${TSC_SEEDED}})"
      # The fast suites have exited by this point, including any nested fixture gates.
      if tsc_buildinfo_valid "$TSC_LOCAL_BUILDINFO"; then
        tsc_publish_buildinfo "$TSC_GATE_CACHE_FILE" || echo "typecheck: could not update gate cache" >&2
        git rev-parse --verify HEAD >"${TSC_LOCAL_BUILDINFO}.sha" 2>/dev/null || rm -f "${TSC_LOCAL_BUILDINFO}.sha"
        if [[ "$(git rev-parse --abbrev-ref HEAD 2>/dev/null)" == "main" \
          && -z "$(git status --porcelain --untracked-files=no 2>/dev/null | head -1)" ]] \
          && tsc_publish_buildinfo "$TSC_CACHE_FILE" 2>/dev/null; then
          cp "${TSC_LOCAL_BUILDINFO}.sha" "${TSC_CACHE_FILE}.sha" 2>/dev/null || rm -f "${TSC_CACHE_FILE}.sha"
        fi
      fi
    else
      echo "PASS: typecheck"
    fi
  fi
fi

step "unwired-export / cycle / doc-citation ratchet"
if (( RUN_UNWIRED == 0 )); then
  echo "unwired-export ratchet: SKIPPED (${SKIP_WHY:-narrow diff does not touch src/, scripts/, worker/, or ARCHITECTURE.md})"
  phase_record SKIPPED "unwired-export ratchet"
else
  cat "$GATE_LOG_DIR/unwired.log"
  if [[ "${CHK_RC[unwired]:-}" == "ABORTED" ]]; then
    echo "ABORTED (fail-fast): unwired-export ratchet did not finish within ${FAILFAST_GRACE_S}s of the first failure (${FAILFAST_REASON})" >&2
    fail=1
    phase_record ABORTED "unwired-export ratchet" "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc.t"
  elif (( unwired_rc != 0 )); then
    echo "FAILED: unwired-export ratchet (node scripts/check-unwired.ts)" >&2
    fail=1
    phase_record FAIL "unwired-export ratchet" "$GATE_LOG_DIR/unwired.log" "$GATE_LOG_DIR/unwired.rc.t"
  else
    phase_record PASS "unwired-export ratchet" "" "$GATE_LOG_DIR/unwired.rc.t"
  fi
fi

step "fast behavioral suites + quarantine/orphan gate"
if (( PREFLIGHT == 1 )) && [[ "$PREFLIGHT_TEST_MODE" == "error" ]]; then
  echo "FAILED: preflight affected-suite selection: ${PREFLIGHT_TEST_REASON}" >&2
  fail=1
  phase_record FAIL "preflight affected-suite selection (${PREFLIGHT_TEST_REASON})"
elif (( PREFLIGHT == 1 )) && [[ "$FAST_TEST_MODE" == "skip" ]]; then
  echo "fast-tests: SKIPPED (--preflight: ${PREFLIGHT_TEST_REASON}; merge-stream.sh runs the full set on the merged tree)"
  phase_record SKIPPED "fast behavioral suites (--preflight: no affected runnable suite)"
elif [[ "$FAST_TEST_MODE" == "skip" ]]; then
  echo "fast-tests: SKIPPED (${SKIP_WHY:-narrow non-code diff})"
  phase_record SKIPPED "fast behavioral suites (${SKIP_WHY:-narrow non-code diff})"
elif (( FAST_KILLED == 1 || FAST_LATE_SKIPPED == 1 )); then
  [[ -f "$GATE_LOG_DIR/fast.log" ]] && tail -5 "$GATE_LOG_DIR/fast.log"
  echo "fast-tests: KILLED (fail-fast after '${FAILFAST_REASON}' failed; fix the static failure and re-run)" >&2
  fail=1
  phase_record KILLED "fast behavioral suites (fail-fast after '${FAILFAST_REASON}')"
else
  [[ -f "$GATE_LOG_DIR/fast.log" ]] && cat "$GATE_LOG_DIR/fast.log"
  if [[ -f "$GATE_LOG_DIR/fast-late.log" ]]; then
    printf '\n-- build-consumer suites (after background prebuild)\n'
    cat "$GATE_LOG_DIR/fast-late.log"
  fi
  # Failing-phase log for the summary tail: the build-consumer run when it is the one that failed.
  fast_phase_log="$GATE_LOG_DIR/fast.log"
  [[ ! -f "$fast_phase_log" ]] || [[ -n "$fast_late_pid" && "${fast_late_rc:-0}" != "0" ]] && fast_phase_log="$GATE_LOG_DIR/fast-late.log"
  if (( fast_rc != 0 )); then
    echo "FAILED: fast behavioral suites / quarantine / orphan check" >&2
    fail=1
    phase_record FAIL "fast behavioral suites / quarantine / orphan check" "$fast_phase_log" "$GATE_LOG_DIR/fast.rc.t"
  else
    phase_record PASS "fast behavioral suites / quarantine / orphan check" "" "$GATE_LOG_DIR/fast.rc.t"
  fi
fi

if (( ${#SLICE_ARGS[@]} > 0 && fail != 0 )); then
  step "targeted slice"
  echo "skipped (fail-fast: gate already failed)"
elif (( ${#SLICE_ARGS[@]} > 0 )); then
  slice_t="$GATE_LOG_DIR/slice.t"
  pre_fail=$fail
  _st="$EPOCHREALTIME"
  run "targeted slice" bash scripts/bench-slice.sh "${SLICE_ARGS[@]}"
  printf '%s %s\n' "$_st" "$EPOCHREALTIME" >"$slice_t"
  phase_record "$([[ $fail -eq $pre_fail ]] && echo PASS || echo FAIL)" "targeted slice (bench-slice.sh)" "" "$slice_t"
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
if (( FULL == 1 && fail != 0 )); then
  step "full release gate"
  echo "skipped (fail-fast: gate already failed)"
elif (( FULL == 1 )); then
  step "full release gate"
  pre_fail=$fail
  _st="$EPOCHREALTIME"
  full_rc=0
  run_full_release_gate || full_rc=$?
  (( full_rc == 0 )) || { echo "FAILED: full gate (reverify-v5.sh --full exit $full_rc)" >&2; fail=1; }
  printf '%s %s\n' "$_st" "$EPOCHREALTIME" >"$GATE_LOG_DIR/full.t"
  phase_record "$([[ $fail -eq $pre_fail ]] && echo PASS || echo FAIL)" "full release gate (reverify-v5.sh --full)" "" "$GATE_LOG_DIR/full.t"
fi

phase_summary

gate_elapsed=$(( $(date +%s) - gate_t0 ))
if (( PREFLIGHT == 1 )); then
  printf '\nworker-gate: PREFLIGHT %s (%ss; not a merge gate — merge-stream.sh runs the full gate)\n' \
    "$([[ $fail -eq 0 ]] && echo PASS || echo FAIL)" "$gate_elapsed"
else
  printf '\nworker-gate: %s (%ss)\n' "$([[ $fail -eq 0 ]] && echo PASS || echo FAIL)" "$gate_elapsed"
fi
exit "$fail"
