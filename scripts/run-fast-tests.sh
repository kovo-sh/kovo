#!/usr/bin/env bash
# Unified fast zero-LLM verification gate + parallel hermetic test runner (`cq-3-merge-gate`, `R2-02`).
#
# Runs:
#   1. npx tsc --noEmit                         (skipped with --suites-only or --check-only)
#   2. bash scripts/worker-gate.sh              (skipped with --suites-only or --check-only)
#   3. Per-case v2 QUARANTINE.json validation + recursive orphan-test check + all non-excluded
#      fast zero-LLM tests/*.test.ts and tests/{sim,kernel-prop,chaos,coding-prove}/*.test.ts suites
#      (INCLUDING files with per-case quarantine entries)
#      in parallel via `node --test` under `scripts/runtime-profile.ts` hermetic env + hardened
#      Node flags, with TAP per-case drift detection and 2-pass stale-entry verification.
#
# UI tier (Test-Suite v2 Move 2a): real Playwright/Chromium suites live in tests/ui/*.test.ts and are
# NOT part of the default backend fast gate (no Chromium there unless asked for, see below). `--ui-only` runs just the
# UI tier and `--include-ui` runs both; UI suites never share a process (always isolated) and at most
# KOVO_UI_TEST_JOBS (default 4, also capped by --jobs) run concurrently so Chromium never stampedes.
# UI_TIER_PINNED lists top-level real-Chromium suites that belong to the UI tier but cannot be git mv'd
# yet. Backend suites run with PLAYWRIGHT_BROWSERS_PATH pointed at a missing sentinel, so a backend case that
# needs Chromium skips itself here; KOVO_FAST_TEST_ALLOW_CHROMIUM=1 lets it find the host's browser. GitHub has a
# browser in fast-tests and e2e-ui and says so with KOVO_REQUIRE_BROWSER_TESTS=1: backend suites find it, and a case that
# skips for want of a browser fails its file (scripts/lib/fast-test-required-browser.mts).
# tests/t2-ui-tier-split.test.ts guards that no top-level suite imports Playwright again.
#
# Scheduling: CPU/memory-aware default concurrency (4..24 from os.availableParallelism());
# longest-expected-first (LPT) ordering from per-file timing history; shared NODE_COMPILE_CACHE for
# child processes; `--json` reports per-file `files[].ms` and `files[].mode`.
# Warm executor (scripts/lib/fast-test-worker-pool.mts, admission facts in scripts/lib/fast-test-batches.mjs): every
# file whose static process-global mutations the warm driver contains per file runs file-scoped in a persistent
# forked runner process (one file at a time, own hermetic KOVO_DATA_DIR/TMPDIR sandbox, runtime isolation trap,
# exact per-file TAP/CPU/wall); env-profile files (KOVO_ALLOW_LOCAL_LAB=1, ...) and read-only repo guards only share
# a process with files of the same affinity. A trap hit, lost process, or failure the TAP does not attribute re-runs
# the file isolated (authoritative; a warm failure the isolated run passes is a WARM_FALLBACK_RED line and is
# learned host-side). Per-case quarantine entries never isolate a file. UI, sim/, `// @isolated`, uncontained
# mutations, and impure kernel suites stay one hermetic process per file (KOVO_WARM_POOL=0: every file).
# Affected-first: test files matching `git diff main...HEAD` + working-tree
# changes run at the front of the queue. Contention-flake retry (scripts/run-fast-tests.mjs
# runIsolatedFlakeRetries): a file that failed while overlapping another in-flight unit is re-run ONCE
# serially after the pool drains; a 2nd failure stays a hard FAIL, an isolated pass is reported as
# FLAKY_PASS and appended to ${KOVO_FLAKE_LEDGER:-<queue dir>/flake-ledger.jsonl} (a shard child: gate log, lib/flake-ledger-sink.mts).
# Opt out with --no-flake-retry or KOVO_NO_FLAKE_RETRY=1. Contended-timeout retry
# (scripts/lib/contended-timeout-retry.mts): when the only remaining failures are <= 3 timeouts of files
# never retried in isolation and the host was loaded (loadavg1m >= KOVO_CONTENDED_LOAD_SHARE x cores,
# default 0.75, or a >= 5s host test-slot wait), each re-runs once at concurrency=1; all pass ->
# CONTENTION_FLAKE_CLEARED + a `contention_flake` row in the same flake ledger,
# any retry failing or timing out again stays a hard FAIL. Same opt-out. An overloaded host (dual-horizon CPU
# load per core > OVERLOAD_LOAD_PER_CORE) that is a shard of a split gate never re-runs a timed-out file, by this retry,
# the flake retry or the warm fallback: CONTENDED_RETRY_CROSS_HOST, the files stay FAIL and the gate re-runs them on
# another node (scripts/lib/sharded-gate-cross-host-retry.mts). Every file that stays
# FAIL prints one GATE_FILE_FAIL_CAUSE line (timeout | failure, lib/flake-ledger-sink.mts), typed over all of its runs. A file killed
# as stuck (lib/fast-test-stuck-watch.mts) or at the outer wall cap is a TEST_TIMEOUT FAIL even when a case failed first (classifyFileRun).
#
# Usage:
#   bash scripts/run-fast-tests.sh
#   bash scripts/run-fast-tests.sh --quarantine tests/QUARANTINE.json
#   bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json
#   bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --shard 1/6
#   bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --file tests/foo.test.ts
#   bash scripts/run-fast-tests.sh --files tests/a.test.ts,tests/b.test.ts [--file tests/c.test.ts] [--file-timeout-sec 60]
#   bash scripts/run-fast-tests.sh --check-only --quarantine tests/QUARANTINE.json [--now YYYY-MM-DD]
#   bash scripts/run-fast-tests.sh --suites-only --ui-only --quarantine tests/QUARANTINE.json   # tests/ui only
#   bash scripts/run-fast-tests.sh --suites-only --include-ui --quarantine tests/QUARANTINE.json
#   KOVO_UI_TEST_JOBS=2 ...                 # max concurrent tests/ui Chromium suites (default 4)
#   KOVO_FAST_TEST_ALLOW_CHROMIUM=1 ...     # let backend suites find the host Playwright Chromium
#   KOVO_REQUIRE_BROWSER_TESTS=1 ...        # the same, and a case that skips for want of a browser fails its file
#   KOVO_FAST_TEST_JOBS=12 bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json
#   KOVO_FAST_TEST_COMPILE_CACHE=0 ...      # disable the shared V8/TS compile cache
#   KOVO_FAST_TEST_TIMINGS=0 ...            # ignore/skip updating host timing history (seed only)
#   KOVO_WARM_POOL=0 ...                    # isolated reference run: 1 hermetic process per file, no warm pool
#   KOVO_AFFECTED_FIRST=0 ...               # disable affected-first ordering (default on)
#   KOVO_NO_FLAKE_RETRY=1 ...               # no isolated contention-flake retry (same as --no-flake-retry)
#   KOVO_FAST_TEST_BATCH_SEED=<seed.json>   # timing seed for --shard packing + LPT order (default scripts/fast-test-timings.json)
#   bash scripts/run-fast-tests.sh --suites-only --pool                  # 2-box sharding across local + kovo-worker-1 (or KOVO_FAST_TESTS_POOL=1)
#   bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json [--file h ...] --files-stream <token>
#     # incremental file-list input (merge-gate shard): one pool runs the --file/--files-from head plus coordinator
#     # batches pulled ahead of need until END (scripts/lib/fast-test-file-stream.mts; coordinator gate-batch-dispatch.mts)
#     # with --json (pre-enqueue shard): markers go to stderr, stdout is the one report, and a real failure stops the
#     # stream only after every delivered file ran, so the report names every failing file
#     # and --batch-receipts: one receipt line per finished file list, before the report (lib/fast-test-batch-receipts.mts)
#   bash scripts/run-fast-tests.sh --suites-only --update-timings-seed   # refresh scripts/fast-test-timings.json
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
# Every child runs under this `node` (process.execPath): upgrade an off-pin node to the mise.toml-pinned install, then
# any remaining mismatch fails closed with NODE_RUNTIME_MISMATCH (exit 78), never as a test FAIL; a host without the
# pinned install prints one NODE_RUNTIME_PIN_UNENFORCED line (scripts/lib/node-runtime-pin.mts).
# shellcheck source=lib/prefer-mise-node.sh
. scripts/lib/prefer-mise-node.sh
prefer_mise_node
node scripts/lib/node-runtime-pin.mts || exit $?
# LOCAL_DISABLED_FORBID_HEAVY (exit 75): a host whose compute-pool registry parks `local` never runs suites here
# (lib/forbid-local-heavy.mts decides). Only a test fixture that copies this script without scripts/lib lacks it.
[[ ! -f scripts/lib/forbid-local-heavy.mts ]] || node scripts/lib/forbid-local-heavy.mts run-fast-tests.sh "$@" || exit $?

QUARANTINE_PATH=""
SUITES_ONLY=0
CHECK_ONLY=0
NOW_DATE=""
TESTS_DIR="tests"
JOBS_OVERRIDE=""
JSON_OUT=0
UPDATE_TIMINGS_SEED=0
SKIP_GIT_CAP_CHECK=0
SHARD_SPEC=""
BACKLOG_PATH=""
PREV_QUARANTINE_PATH=""
FORBID_KERNEL_VERDICTS=0
ONLY_FILES=()
FILES_FROM=""
FILES_STREAM=""
BATCH_RECEIPTS=0
UI_MODE="exclude"
POOL_MODE=0
PRINT_TIMEOUTS=0
PRINT_JOBS=0
SCOPED_MODE=0
SCOPED_ARGS=()
if [[ "${KOVO_FAST_TESTS_POOL:-0}" == "1" || "${KOVO_FAST_TESTS_POOL:-}" == "true" ]]; then
  POOL_MODE=1
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --quarantine) QUARANTINE_PATH="${2:?--quarantine requires a path}"; shift 2;;
    --backlog) BACKLOG_PATH="${2:?--backlog requires a path}"; shift 2;;
    --prev-quarantine) PREV_QUARANTINE_PATH="${2:?--prev-quarantine requires a path}"; shift 2;;
    --forbid-kernel-verdicts) FORBID_KERNEL_VERDICTS=1; shift;;
    --suites-only) SUITES_ONLY=1; shift;;
    --check-only) CHECK_ONLY=1; SUITES_ONLY=1; shift;;
    --now) NOW_DATE="${2:?--now requires YYYY-MM-DD}"; shift 2;;
    --tests-dir) TESTS_DIR="${2:?--tests-dir requires a directory}"; shift 2;;
    --jobs) JOBS_OVERRIDE="${2:?--jobs requires an integer}"; shift 2;;
    --shard) SHARD_SPEC="${2:?--shard requires <k>/<N>}"; shift 2;;
    --shard=*) SHARD_SPEC="${1#--shard=}"; shift;;
    --file) ONLY_FILES+=("${2:?--file requires a test file path}"); shift 2;;
    --file=*) ONLY_FILES+=("${1#--file=}"); shift;;
    --files) SCOPED_MODE=1; IFS=',' read -r -a _kovo_sf <<< "${2:?--files requires f1,f2,...}"; ONLY_FILES+=("${_kovo_sf[@]}"); shift 2;;
    --file-timeout-sec) SCOPED_ARGS+=(--file-timeout-sec "${2:?--file-timeout-sec requires seconds}"); shift 2;;
    --concurrency) SCOPED_ARGS+=(--concurrency "${2:?--concurrency requires an integer}"); shift 2;;
    --files-from) FILES_FROM="${2:?--files-from requires a file path}"; shift 2;;
    --files-from=*) FILES_FROM="${1#--files-from=}"; shift;;
    --files-stream) FILES_STREAM="${2:?--files-stream requires a token}"; shift 2;;
    --batch-receipts) BATCH_RECEIPTS=1; shift;;
    --pool) POOL_MODE=1; shift;;
    --no-pool) POOL_MODE=0; shift;;
    --json) JSON_OUT=1; shift;;
    --update-timings-seed) UPDATE_TIMINGS_SEED=1; shift;;
    --skip-git-cap-check) SKIP_GIT_CAP_CHECK=1; shift;;
    --ui-only) UI_MODE="only"; shift;;
    --include-ui) UI_MODE="include"; shift;;
    --print-timeouts) PRINT_TIMEOUTS=1; CHECK_ONLY=1; SUITES_ONLY=1; shift;;
    --print-jobs) PRINT_JOBS=1; CHECK_ONLY=1; SUITES_ONLY=1; shift;;
    --no-flake-retry) export KOVO_NO_FLAKE_RETRY=1; shift;;
    -h|--help) sed -n '2,/^set -uo pipefail$/{/^set -uo pipefail$/!p}' "$0"; exit 0;;
    *) echo "unknown option: $1" >&2; exit 2;;
  esac
done

if [[ -n "$FILES_FROM" ]]; then
  if [[ ! -f "$FILES_FROM" ]]; then
    echo "FAIL: --files-from file not found: $FILES_FROM" >&2
    exit 2
  fi
  while IFS= read -r _kovo_ff_line || [[ -n "$_kovo_ff_line" ]]; do
    _kovo_ff_line="${_kovo_ff_line%$'\r'}"
    [[ -n "$_kovo_ff_line" ]] && ONLY_FILES+=("$_kovo_ff_line")
  done < "$FILES_FROM"
  unset _kovo_ff_line
fi

# Incremental file-list input: ONE pool runs the --file/--files-from head and every batch the coordinator streams in
# (scripts/lib/fast-test-file-stream.mts `openGateBatchSource`).
if [[ -n "$FILES_STREAM" ]]; then
  (( SCOPED_MODE == 0 && POOL_MODE == 0 )) && [[ -z "$SHARD_SPEC" ]] \
    || { echo "FAIL: --files-stream cannot be combined with --files, --pool or --shard" >&2; exit 2; }
fi
if (( BATCH_RECEIPTS == 1 )) && [[ -z "$FILES_STREAM" || "$JSON_OUT" != 1 ]]; then
  echo "FAIL: --batch-receipts requires --files-stream and --json" >&2
  exit 2
fi

# Neither the scoped runner nor another machine applies KOVO_REQUIRE_BROWSER_TESTS, so they refuse it.
if [[ "${KOVO_REQUIRE_BROWSER_TESTS:-}" == 1 ]] && (( SCOPED_MODE == 1 || POOL_MODE == 1 )); then
  echo "FAIL: KOVO_REQUIRE_BROWSER_TESTS=1 cannot be combined with --files or --pool (use --file)" >&2
  exit 2
fi

# Share one V8 cache with hermetic children in EVERY run mode, so this sits above the scoped exec: it exports or unsets
# NODE_COMPILE_CACHE, and buildHermeticTestEnv (runtime-profile.ts) hands that to each child. When over budget, evict the
# least recently accessed bytecode files first so a cold checkout does not flush the warm dependency cache.
# A checkout on a pool machine brings its own folder in NODE_COMPILE_CACHE; everything else shares one (node-compile-cache.mts).
FAST_TEST_COMPILE_CACHE_DIR="${KOVO_FAST_TEST_COMPILE_CACHE:-${NODE_COMPILE_CACHE:-${HOME:-/tmp}/.cache/kovo/node-compile-cache}}"
if [[ "$FAST_TEST_COMPILE_CACHE_DIR" == 0 || "$FAST_TEST_COMPILE_CACHE_DIR" == off || "${KOVO_NODE_COMPILE_CACHE:-}" == 0 ]] ||
  ! mkdir -p "$FAST_TEST_COMPILE_CACHE_DIR"; then
  unset NODE_COMPILE_CACHE
else
  export NODE_COMPILE_CACHE="$FAST_TEST_COMPILE_CACHE_DIR"
  # --check-only / --print-* spawn no test child, so they skip the prune (a du + find|sort walk over ~10^5 cache entries). The
  # walk runs at most once per 30 min per cache dir (the .kovo-prune.stamp sentinel's mtime), never on every run. A runner
  # nested in a `node --test` suite never prunes a cache dir it only inherited. A gate slot's folder is trimmed when the
  # slot is given back (pool-remote-run.mts), never while tests run.
  (( CHECK_ONLY == 1 )) || [[ "$NODE_COMPILE_CACHE" == */kovo-gate-slot-*/node-compile-cache ]] ||
    [[ -n "${NODE_TEST_CONTEXT:-}" && -z "${KOVO_FAST_TEST_COMPILE_CACHE:-}" ]] || (
    flock -n 9 || exit 0
    stamp="$NODE_COMPILE_CACHE/.kovo-prune.stamp"
    [[ -n "$(find "$stamp" -maxdepth 0 -mmin -30 2>/dev/null)" ]] && exit 0
    touch -- "$stamp" 2>/dev/null || true
    limit_mb="${KOVO_FAST_TEST_COMPILE_CACHE_MAX_MB:-2048}"
    [[ "$limit_mb" =~ ^[0-9]+$ ]] || exit 0
    . scripts/lib/node-compile-cache-prune.sh
    kovo_prune_compile_cache "$NODE_COMPILE_CACHE" "$((10#$limit_mb * 1024))"
  ) 9>>"$NODE_COMPILE_CACHE/.kovo-prune.lock"
fi

# Scoped worker mode (--files): only the named files, 2 GB heap, --test-force-exit, <=4 jobs, per-file
# wall cap (--file-timeout-sec, default 60) and PASS/TEST_FAIL/TEST_TIMEOUT/OPEN_HANDLE_HANG classes.
if (( SCOPED_MODE == 1 )); then
  [[ -n "$JOBS_OVERRIDE" ]] && SCOPED_ARGS+=(--concurrency "$JOBS_OVERRIDE")
  exec node scripts/lib/fast-test-hang-classifier.mts "${SCOPED_ARGS[@]}" "${ONLY_FILES[@]}"
fi

SHARD_INDEX=""
SHARD_TOTAL=""
if [[ -n "$SHARD_SPEC" ]]; then
  if [[ ! "$SHARD_SPEC" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]]; then
    echo "FAIL: invalid --shard value '$SHARD_SPEC' (expected <k>/<N> with integers 1 <= k <= N)" >&2
    exit 2
  fi
  SHARD_INDEX="${BASH_REMATCH[1]}"
  SHARD_TOTAL="${BASH_REMATCH[2]}"
  if (( SHARD_INDEX < 1 || SHARD_INDEX > SHARD_TOTAL )); then
    echo "FAIL: invalid --shard value '$SHARD_SPEC' (require 1 <= k <= N)" >&2
    exit 2
  fi
fi

if [[ "$CHECK_ONLY" -eq 0 && ! -d node_modules ]]; then
  echo "FAIL: node_modules missing — run 'npm ci' (or symlink main checkout's node_modules) first." >&2
  exit 2
fi

# Protect /tmp tmpfs by defaulting TMPDIR to a per-run subdir under
# ${KOVO_TMPDIR:-$HOME/guardian-bench-tmp} when TMPDIR is unset/empty,
# bridged via a short /tmp/kt-XXXX symlink whenever the real path exceeds 24 bytes
# so Linux AF_UNIX sun_path (108-byte cap) stays short while bytes live on disk.
RUN_TMPDIR=""
RUN_TMPDIR_LINK=""
ONLY_FILES_LIST=""
cleanup_run_tmpdir() {
  if [[ -n "${ONLY_FILES_LIST:-}" ]]; then rm -f "$ONLY_FILES_LIST" >/dev/null 2>&1 || true; fi
  if [[ -n "${RUN_TMPDIR_LINK:-}" && ( -L "$RUN_TMPDIR_LINK" || -e "$RUN_TMPDIR_LINK" ) ]]; then
    rm -f "$RUN_TMPDIR_LINK" >/dev/null 2>&1 || true
  fi
  if [[ -n "${RUN_TMPDIR:-}" && -e "$RUN_TMPDIR" ]]; then
    rm -rf "$RUN_TMPDIR" >/dev/null 2>&1 || true
  fi
}
trap cleanup_run_tmpdir EXIT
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

export NODE_OPTIONS="${NODE_OPTIONS:---max-old-space-size=2048}"

# Categorized, documented exclude list for non-fast tests/*.test.ts suites (tier|file|reason).
# Every tests/**/*.test.ts file must be either fast-run (possibly with per-case quarantine entries)
# or in this categorized list.
EXCLUDE_SPECS=(
  # docker-live: Live-LLM / Docker-daemon / real kovo-worker:v4 container suites
  "docker-live|tests/boundaries-docker.test.ts|real kovo-worker:local Docker containers + real Playwright Chromium"
  "docker-live|tests/v2-upgrades.test.ts|spawns real Docker worker container for source audit"
  "docker-live|tests/v4-m5-lab-iast-ui.test.ts|real Chromium: a browser WebSocket through the broker"
  "docker-live|tests/v5-gate-worker-lifecycle.test.ts|Docker-gated container lifecycle/reclaim tests"
  "docker-live|tests/v6-verify.test.ts|Docker-gated kovo-worker:v4 verification tests"
  "docker-live|tests/container-db-contracts-docker.test.ts|real Docker/Podman + postgres:16-alpine contracts (CI docker-smoke, KOVO_REQUIRE_DOCKER_TESTS=1)"

  # ui-broken: tests/ui suites already failing on main before the Move 2a eviction (they were excluded and
  # never ran in CI). Kept out of --ui-only so e2e-ui stays green; fix and drop the entry to enable.
  "ui-broken|tests/ui/e2e-findings-ux.test.ts|pre-existing on main: 'footer: Copy fix prompt' case fails (12/13 pass); per-case quarantine needs the QUARANTINE.json lease"
)

# UI tier members that still live at top level (tier|file|reason): real-Chromium suites that run with
# --ui-only / --include-ui (CI e2e-ui job), never in the backend fast gate. Each entry names what blocks
# its `git mv` into tests/ui/; move it (and drop the entry) once that lease frees.
UI_TIER_PINNED=(
  "ui-pinned|tests/ux-consent-sticky.test.ts|Playwright UI suite"
  "ui-pinned|tests/ux-round0-stepper.test.ts|Playwright UI suite"
  "ui-pinned|tests/ux-zero-persona-warn.test.ts|Playwright UI suite"
  "ui-pinned|tests/universal-browser-auth.test.ts|real Chromium via src browser-session helpers"
  "ui-pinned|tests/ux-wave-settings-auth.test.ts|real Chromium via persona-auth adapters; git mv blocked on its QUARANTINE.json entry"
  "ui-pinned|tests/v4-m2-broker-browser-probes.test.ts|real Chromium ScopedBrowser sessions; git mv blocked on QUARANTINE.json entries"
  "ui-pinned|tests/v3-protocol-browser.test.ts|real Chromium ScopedBrowser/browser_chain sessions (indirect launch via src/server, no Playwright import so tests/ui/ Playwright-suite guard blocks git mv)"
  "ui-pinned|tests/v7-cut3e-retire.test.ts|real Chromium browser_sink confirm/retest (indirect launch via src/server floor-recipe browserSessionSeam, no Playwright import so tests/ui/ guard blocks git mv)"
)

gate_fail=0

if (( SUITES_ONLY == 0 )); then
  echo "== 1/3 Typecheck (npx tsc --noEmit)"
  if npx tsc --noEmit; then
    echo "PASS: tsc --noEmit"
  else
    echo "FAIL: tsc --noEmit" >&2
    gate_fail=1
  fi

  echo
  echo "== 2/3 Worker gate (bash scripts/worker-gate.sh)"
  if bash scripts/worker-gate.sh; then
    echo "PASS: worker-gate.sh"
  else
    echo "FAIL: worker-gate.sh" >&2
    gate_fail=1
  fi

  echo
  echo "== 3/3 Fast zero-LLM unit suites (hermetic node --test in parallel)"
fi

# Live unit-pool slots (GATE-SLOTS-6 a): auto-sized jobs (the default below, or worker-gate's KOVO_FAST_TEST_JOBS_AUTO
# plan) are only the pool's ceiling, and runUnitPool re-sizes before every unit start from this node's free cores right
# now (run-fast-tests.mjs createLiveSlotSizer over scripts/lib/dynamic-test-slots.mts), so concurrent gates and coding
# workers on one host share the cores their live load leaves free instead of a start-time split. Explicit --jobs N /
# KOVO_FAST_TEST_JOBS=N (1..48) / KOVO_TEST_CONCURRENCY=N are operator budgets and are never re-sized.
JOBS_LIVE=false
DEFAULT_JOBS_FLAG=--print-adaptive-concurrency # honours KOVO_TEST_CONCURRENCY
if [[ -z "$JOBS_OVERRIDE" && -z "${KOVO_TEST_CONCURRENCY:-}" ]] \
  && [[ -z "${KOVO_FAST_TEST_JOBS:-}" || "${KOVO_FAST_TEST_JOBS_AUTO:-0}" == "1" ]]; then
  JOBS_LIVE=true
  DEFAULT_JOBS_FLAG=--print-live-ceiling # host slot count, <= 1 job / ~1.5 GiB RAM; never the load at start
fi
DEFAULT_JOBS="$(node "${ROOT}/scripts/run-fast-tests.mjs" "$DEFAULT_JOBS_FLAG" 2>/dev/null || echo 8)"
if ! [[ "$DEFAULT_JOBS" =~ ^[0-9]+$ ]]; then DEFAULT_JOBS=8; fi

JOBS="${JOBS_OVERRIDE:-${KOVO_FAST_TEST_JOBS:-$DEFAULT_JOBS}}"
if (( JOBS > 48 )); then JOBS=48; fi
if (( JOBS < 1 )); then JOBS=1; fi
JOBS_NOTE="fixed (explicit jobs)"
[[ "$JOBS_LIVE" == false ]] || JOBS_NOTE="live: <= ${JOBS}, re-sized from free cores before every unit start"
if (( PRINT_JOBS == 1 )); then
  printf '{"jobs":%s,"live":%s,"note":"%s"}\n' "$JOBS" "$JOBS_LIVE" "$JOBS_NOTE"
  exit 0
fi

# Per-file wall-time history: the host-side live EMA overlay (scripts/lib/fast-test-timings-live.mts, default
# ~/.cache/kovo/fast-test-timings-live.json) over the checked-in seed drives LPT scheduling; every run folds its
# samples in. KOVO_FAST_TEST_TIMINGS=<path> relocates it, KOVO_FAST_TEST_TIMINGS=0 ignores and skips updating it.
export FAST_TEST_UPDATE_TIMINGS_SEED="$UPDATE_TIMINGS_SEED"

EXCLUDED_JOINED="$(printf '%s\n' "${EXCLUDE_SPECS[@]}")"
# The selected file list travels as a file (path in env), never as one env string: a full-corpus selection
# exceeds Linux MAX_ARG_STRLEN (128 KiB per string) and exec of node fails with E2BIG.
if (( ${#ONLY_FILES[@]} > 0 )); then
  ONLY_FILES_LIST="$(mktemp "${TMPDIR:-/tmp}/kovo-fast-only-XXXXXX")" \
    || { echo "FAIL: cannot create the selected-file list under ${TMPDIR:-/tmp}" >&2; exit 2; }
  printf '%s\n' "${ONLY_FILES[@]}" >"$ONLY_FILES_LIST" \
    || { echo "FAIL: cannot write the selected-file list $ONLY_FILES_LIST" >&2; exit 2; }
fi
export EXCLUDED_JOINED FAST_TEST_JOBS="$JOBS" FAST_TEST_JOBS_LIVE="$JOBS_LIVE"
export FAST_TEST_ONLY_FILES_PATH="$ONLY_FILES_LIST"
export FAST_TEST_QUARANTINE="$QUARANTINE_PATH"
export FAST_TEST_CHECK_ONLY="$CHECK_ONLY"
export FAST_TEST_NOW="$NOW_DATE"
export FAST_TEST_DIR="$TESTS_DIR"
export FAST_TEST_JSON="$JSON_OUT"
export FAST_TEST_SKIP_GIT_CAP="$SKIP_GIT_CAP_CHECK"
export FAST_TEST_SHARD_INDEX="$SHARD_INDEX"
export FAST_TEST_SHARD_TOTAL="$SHARD_TOTAL"
export FAST_TEST_BACKLOG="$BACKLOG_PATH"
export FAST_TEST_PREV_QUARANTINE="$PREV_QUARANTINE_PATH"
export FAST_TEST_FORBID_KERNEL_VERDICTS="$FORBID_KERNEL_VERDICTS"
export FAST_TEST_AFFECTED_FIRST="${KOVO_AFFECTED_FIRST:-1}"
export FAST_TEST_AFFECTED_BASE="${KOVO_AFFECTED_BASE:-main}"
export FAST_TEST_BATCH_SEED="${KOVO_FAST_TEST_BATCH_SEED:-}"
export FAST_TEST_UI_MODE="$UI_MODE"
export FAST_TEST_UI_JOBS="${KOVO_UI_TEST_JOBS:-4}"
export FAST_TEST_ALLOW_CHROMIUM="${KOVO_FAST_TEST_ALLOW_CHROMIUM:-0}"
export FAST_TEST_POOL="$POOL_MODE"
export FAST_TEST_PRINT_TIMEOUTS="$PRINT_TIMEOUTS"
export FAST_TEST_FILES_STREAM="$FILES_STREAM"
export FAST_TEST_BATCH_RECEIPTS="$BATCH_RECEIPTS"
UI_PINNED_JOINED="$(printf '%s\n' "${UI_TIER_PINNED[@]}")"
export UI_PINNED_JOINED

node --input-type=module <<'EOF'
import { execFile, execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { availableParallelism, hostname, loadavg, tmpdir } from 'node:os'
import { dirname, join, posix, relative, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'
// --json reports go out with a synchronous fd-1 write: console.log on a POSIX pipe is async, so a
// process.exit() right after it truncates large reports (the 146 KB inventory was cut at 128 KiB).
// writeFdAllSync: a full non-blocking pipe (ssh to a pool node) answers EAGAIN instead of blocking.
const { writeFdAllSync } = await import(pathToFileURL(resolve('scripts/lib/write-fd-all-sync.mts')).href)
const writeStdoutSync = text => writeFdAllSync(1, `${text}\n`)

const repoRoot = resolve('.')
const tiersMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/test-tiers.ts')).href)
const profileMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/runtime-profile.ts')).href)
const { removeTestSandboxDir } = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-sandbox-cleanup.mts')).href)
// GATE-CACHE unit cache (KOVO_GATE_UNIT_CACHE=shadow|enforce): every file runs as one traced unit (isolated child, or
// one segment of its warm runner process: lib/fast-test-warm-units.mts); under `enforce` an isolated first attempt that hits a
// coordinator-seeded entry is skipped (`GATE_UNIT test:<file> outcome=hit`, mode `unit-cache-hit`, a PASS with 0 cases).
const gateUnits = (await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/gate-unit-cache.mts')).href))
  .openGateUnitSession({ lane: 'test', root: repoRoot, jobs: Math.max(1, Number(process.env.FAST_TEST_JOBS) || 8) })

const {
  checkQuarantineManifest,
  diffCalendarDays,
  discoverTestFiles,
  isKernelOrCriticalTestFile,
  isValidIsoDate,
  parseTierSpecs,
  readTestFileTags,
} = tiersMod

const {
  buildHermeticNodeTestArgs,
  buildHermeticTestEnv,
  prepareHermeticTestDir,
  testSandboxRoot,
  parseTapOutput,
  skippedCaseNames,
} = profileMod

const testsDirArg = process.env.FAST_TEST_DIR || 'tests'
const isDefaultTestsDir = testsDirArg === 'tests'
const testsDirAbs = resolve(testsDirArg)
const checkOnly = process.env.FAST_TEST_CHECK_ONLY === '1'
const jsonOut = process.env.FAST_TEST_JSON === '1'
const quarantinePath = (process.env.FAST_TEST_QUARANTINE || '').trim()
const backlogPathArg = (process.env.FAST_TEST_BACKLOG || '').trim()
const prevQuarantineArg = (process.env.FAST_TEST_PREV_QUARANTINE || '').trim()
const forbidKernelVerdicts = process.env.FAST_TEST_FORBID_KERNEL_VERDICTS === '1'
const todayStr = (process.env.FAST_TEST_NOW || '').trim() || new Date().toISOString().slice(0, 10)
const jobs = Math.max(1, Number(process.env.FAST_TEST_JOBS) || 8)
const uiMode = ['only', 'include'].includes(process.env.FAST_TEST_UI_MODE || '') ? process.env.FAST_TEST_UI_MODE : 'exclude'
// Max concurrent tests/ui Chromium suites (never above the overall job count).
const uiJobs = Math.max(1, Math.min(jobs, Number(process.env.FAST_TEST_UI_JOBS) || 4))
// A run that must have a browser turns a skip for want of one into a failure (null: such a skip stays a skip).
const requiredBrowser = process.env.KOVO_REQUIRE_BROWSER_TESTS === '1'
  ? await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-required-browser.mts')).href)
  : null
// Backend suites get a missing Playwright browsers dir, so a node with a browser runs the same cases as one without.
// UI-tier suites keep the real browsers, and so does every suite of a run that allows or requires one.
const allowBackendChromium = requiredBrowser !== null || process.env.FAST_TEST_ALLOW_CHROMIUM === '1'
const NO_CHROMIUM_SENTINEL = '/nonexistent/kovo-backend-fast-gate-has-no-chromium--move-real-browser-suites-to-tests-ui'
// GHA runners are ~2x slower than dev hosts: CI gets 2x the stuck limit and the UI case timeout so a
// slow shared runner never red-locks main on a test that passes locally.
const IS_CI = process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true'
const CI_TIMEOUT_SCALE = IS_CI ? 2 : 1
// A backend file is stopped after this much wall time, less the time it waited for a core (lib/fast-test-stuck-watch.mts),
// so a loaded host does not use up its limit; its cases have no timeout of the runner's own.
// The pre-queue check refuses a changed file that needs more processor time than this (lib/pre-enqueue-test-cpu.mts).
const FILE_LIMIT_MS = 55_000
const FILE_STUCK_MS = FILE_LIMIT_MS * CI_TIMEOUT_SCALE
// UI suites drive real Chromium (20-80s per file), and keep a plain wall clock: a case timeout and the wall stop.
const UI_TEST_TIMEOUT_MS = 180_000 * CI_TIMEOUT_SCALE
const FILE_WALL_MS = 600_000 // the outer wall stop of every file, UI or backend
if (process.env.FAST_TEST_PRINT_TIMEOUTS === '1') {
  const budgets = { isCi: IS_CI, fileTimeoutMs: FILE_STUCK_MS, uiCaseTimeoutMs: UI_TEST_TIMEOUT_MS, fileWallMs: FILE_WALL_MS }
  writeStdoutSync(JSON.stringify(budgets))
  process.exit(0)
}
const skipGitCapCheck = process.env.FAST_TEST_SKIP_GIT_CAP === '1' || !isDefaultTestsDir
const shardIndexRaw = (process.env.FAST_TEST_SHARD_INDEX || '').trim()
const shardTotalRaw = (process.env.FAST_TEST_SHARD_TOTAL || '').trim()
const shardActive = Boolean(shardIndexRaw || shardTotalRaw)
const shardIndex = shardActive ? Number(shardIndexRaw) : 0
const shardTotal = shardActive ? Number(shardTotalRaw) : 0
if (
  shardActive &&
  (!Number.isInteger(shardIndex) || !Number.isInteger(shardTotal) || shardIndex < 1 || shardIndex > shardTotal)
) {
  console.error(`FAIL: invalid --shard '${shardIndexRaw}/${shardTotalRaw}' (expected integers 1 <= k <= N)`)
  process.exit(2)
}

const onlyFilesPath = process.env.FAST_TEST_ONLY_FILES_PATH || ''
const onlyFilesRaw = (onlyFilesPath ? readFileSync(onlyFilesPath, 'utf8') : '')
  .split(/\r?\n/)
  .map(s => s.trim())
  .filter(Boolean)
// --files-stream: the selection is the head plus every batch the merge-gate coordinator streams in.
const filesStreamToken = (process.env.FAST_TEST_FILES_STREAM || '').trim()
const onlyFilesActive = onlyFilesRaw.length > 0 || filesStreamToken !== ''
if (onlyFilesActive && shardActive) {
  console.error('FAIL: --file cannot be combined with --shard')
  process.exit(2)
}
const onlyFiles = onlyFilesActive
  ? [...new Set(onlyFilesRaw.map(raw => {
      const norm = raw.replace(/\\/g, '/').replace(/^\.\//, '')
      if (norm.startsWith('/')) {
        return relative(repoRoot, norm).split(sep).join(posix.sep)
      }
      return norm
    }))].sort()
  : []

const excludedMap = parseTierSpecs((process.env.EXCLUDED_JOINED || '').split(/\r?\n/))
const uiPinnedMap = parseTierSpecs((process.env.UI_PINNED_JOINED || '').split(/\r?\n/))

const errors = []

// 1. Discover all *.test.ts files recursively under tests/
//    Fast discovery covers top-level tests/*.test.ts plus the approved nested suites
//    tests/{sim,kernel-prop,chaos,coding-prove}/*.test.ts; any other nested *.test.ts must be categorized
//    in EXCLUDE_TESTS or fails the M-35 orphan-test check. tests/ui/*.test.ts is the Playwright/Chromium
//    UI tier: accounted for (never an orphan) but only executed with --ui-only / --include-ui.
const FAST_DISCOVERED_RE = /^tests\/(?:(?:sim|kernel-prop|chaos|coding-prove)\/)?[^/]+\.test\.ts$/
const UI_TIER_RE = /^tests\/ui\/[^/]+\.test\.ts$/
const isUiTierFile = f => UI_TIER_RE.test(f) || uiPinnedMap.has(f)
const allDiscovered = discoverTestFiles(testsDirAbs)
const fastCandidateFiles = allDiscovered.filter(f => FAST_DISCOVERED_RE.test(f) && !isUiTierFile(f))
const uiCandidateFiles = allDiscovered.filter(f => isUiTierFile(f))
const unknownNestedFiles = allDiscovered.filter(f => !FAST_DISCOVERED_RE.test(f) && !isUiTierFile(f))
const discoveredSet = new Set(allDiscovered)

// 2. Validate QUARANTINE.json (schema v2: per-case entries + R3-06 hardened rules): scripts/test-tiers.ts
//    checkQuarantineManifest, the same in-process check the r3-06 quarantine suite runs on the real manifest.
const quarantineCheck = quarantinePath
  ? checkQuarantineManifest({
      repoRoot,
      quarantinePath,
      testsDir: isDefaultTestsDir ? { kind: 'repo' } : { kind: 'custom', arg: testsDirArg, abs: testsDirAbs },
      // No in-repo default: the stream backlog is host-local, so without `--backlog <file>` no
      // kernel/critical quarantine owner can resolve (fail closed).
      backlog: backlogPathArg
        ? { kind: 'file', rel: backlogPathArg }
        : isDefaultTestsDir ? { kind: 'unsupplied' } : { kind: 'off' },
      baseline: prevQuarantineArg
        ? { kind: 'file', path: prevQuarantineArg }
        : skipGitCapCheck ? { kind: 'none' } : { kind: 'git' },
      forbidKernelVerdicts,
      today: todayStr,
      excluded: excludedMap,
      discovered: discoveredSet,
    })
  : null
errors.push(...(quarantineCheck?.errors ?? []))
// Map<file, Map<testName, entry>>
const quarantinedByFile = quarantineCheck?.quarantinedByFile ?? new Map()
const maxQuarantinedCases = quarantineCheck?.maxQuarantinedCases ?? null
const maxKernelVerdictQuarantinedCases = quarantineCheck?.maxKernelVerdictQuarantinedCases ?? null
const totalQuarantinedCases = quarantineCheck?.totalQuarantinedCases ?? 0
const earliestExpiry = quarantineCheck?.earliestExpiry ?? null
const kernelQuarantinedCases = quarantineCheck?.kernelQuarantinedCases ?? 0
const kernelVerdictQuarantinedCases = quarantineCheck?.kernelVerdictQuarantinedCases ?? 0

// 3. Orphan-test check (M-35): every tests/**/*.test.ts must be fast-run or excluded.
//    Skipped when `--file` scopes to an explicit narrow subset of touched test files.
const orphanFiles = []
if (!onlyFilesActive) {
  for (const file of unknownNestedFiles) {
    if (!excludedMap.has(file)) {
      orphanFiles.push(file)
    }
  }
  if (orphanFiles.length > 0) {
    errors.push(
      `Orphan test file(s) not executed by fast discovery glob and not categorized in EXCLUDE_TESTS: ${orphanFiles.join(', ')}`,
    )
  }

  if (isDefaultTestsDir) {
    for (const [file, meta] of excludedMap) {
      // ui-broken rows are checked by the t2 UI tier-split suite (fixture repos copy this script).
      if (!discoveredSet.has(file) && meta.tier !== 'ui-broken') {
        errors.push(`Stale EXCLUDE_TESTS entry (${meta.tier}): ${file} does not exist on disk`)
      }
    }
    // Missing UI_TIER_PINNED files are tolerated here (partial fixture repos copy this script);
    // the t2 UI tier-split suite fails on stale pins in the real repo.
    for (const file of uiPinnedMap.keys()) {
      if (excludedMap.has(file)) {
        errors.push(`UI_TIER_PINNED entry ${file} is also categorized in EXCLUDE_TESTS; keep exactly one`)
      }
    }
  }
} else {
  for (const file of onlyFiles) {
    const absTestFile = isDefaultTestsDir ? resolve(repoRoot, file) : join(testsDirAbs, file.replace(/^tests\//, ''))
    if (!file.endsWith('.test.ts')) {
      errors.push(`Invalid --file '${file}' (must end with .test.ts)`)
    } else if (!existsSync(absTestFile)) {
      errors.push(`Requested --file does not exist: ${file}`)
    }
  }
}

// ALWAYS execute all non-excluded fast files, INCLUDING those with per-case quarantine entries!
// The UI tier selects which of the backend fast set / tests/ui set this invocation runs.
const backendRunFiles = fastCandidateFiles.filter(f => !excludedMap.has(f))
const uiRunFiles = uiCandidateFiles.filter(f => !excludedMap.has(f))
const runFiles = uiMode === 'only'
  ? uiRunFiles
  : uiMode === 'include'
    ? [...backendRunFiles, ...uiRunFiles].sort()
    : backendRunFiles
const skippedByTier = uiMode === 'only' ? backendRunFiles : uiMode === 'include' ? [] : uiRunFiles
const skippedByExclude = allDiscovered.filter(f => excludedMap.has(f))
const quarantinedFileCount = quarantinedByFile.size

// Accounting invariant: every discovered test file is either executed, excluded, or in the tier
// (backend fast vs tests/ui) this invocation did not select.
const accounted = runFiles.length + skippedByExclude.length + skippedByTier.length
if (!onlyFilesActive && accounted !== allDiscovered.length && orphanFiles.length === 0) {
  errors.push(`Test accounting mismatch: ${accounted} accounted != ${allDiscovered.length} discovered`)
}

if (errors.length > 0) {
  if (jsonOut) {
    writeStdoutSync(JSON.stringify({
      ok: false,
      checkOnly,
      discovered: allDiscovered.length,
      fast: runFiles.length,
      uiMode,
      ui: uiRunFiles.length,
      excluded: skippedByExclude.length,
      quarantined: totalQuarantinedCases,
      quarantinedCases: totalQuarantinedCases,
      quarantinedFiles: quarantinedFileCount,
      kernelQuarantinedCases,
      kernelVerdictQuarantinedCases,
      maxQuarantined: maxQuarantinedCases,
      maxQuarantinedCases,
      maxKernelVerdictQuarantinedCases,
      orphans: orphanFiles,
      errors,
    }, null, 2))
  } else {
    console.error(`FAIL: fast-test validation / orphan check failed (${errors.length} error(s)):`)
    for (const err of errors) console.error(`  - ${err}`)
  }
  process.exit(1)
}

// --shard <k>/<N>: deterministic greedy longest-first packing (fast-test-batches.mjs `packShards`)
// over the checked-in timing seed only (or KOVO_FAST_TEST_BATCH_SEED), never host history, so every
// shard host computes the identical exact disjoint partition. Each shard holds floor/ceil(n/N) files
// and the ux-/fix- UI-class suites form their own evenly split stratum. Partial script copies without
// the helper fall back to the legacy alphabetical round-robin.
const PLAYWRIGHT_UI_RE = /^tests\/(?:ux|fix)-[^/]+\.test\.ts$/
const skippedSelectedExcluded = onlyFilesActive ? onlyFiles.filter(f => excludedMap.has(f)) : []
const shardHelperPath = resolve(repoRoot, 'scripts/lib/fast-test-batches.mjs')
const shardHelperMod = shardActive && !onlyFilesActive && existsSync(shardHelperPath)
  ? await import(pathToFileURL(shardHelperPath).href)
  : null
function shardRunFiles() {
  const helper = shardHelperMod
  const stratumOf = f => (PLAYWRIGHT_UI_RE.test(f) ? 0 : 1)
  if (helper && typeof helper.packShards === 'function') {
    const seedPath = (process.env.FAST_TEST_BATCH_SEED || '').trim() || resolve(repoRoot, 'scripts/fast-test-timings.json')
    const expected = helper.seedExpectedMs(readTimingsFile(resolve(seedPath)))
    return helper.packShards({ files: runFiles, shardTotal, expectedMs: expected, stratumOf })[shardIndex - 1].files
  }
  console.error('WARN: scripts/lib/fast-test-batches.mjs packShards unavailable; --shard falls back to round-robin')
  return [...runFiles]
    .sort((a, b) => stratumOf(a) - stratumOf(b) || a.localeCompare(b))
    .filter((_, i) => i % shardTotal === shardIndex - 1)
}
// A fresh array: the admission pass below appends to it.
const selectedRunFiles = onlyFilesActive
  ? onlyFiles.filter(f => !excludedMap.has(f))
  : shardActive
    ? [...shardRunFiles()]
    : [...runFiles]

if (checkOnly) {
  if (jsonOut) {
    writeStdoutSync(JSON.stringify({
      ok: true,
      checkOnly: true,
      scoped: onlyFilesActive,
      // Always the exact list this invocation would run (full lane too: the gate-tree cache's inventory contract).
      selectedFiles: selectedRunFiles,
      ...(onlyFilesActive ? { skippedExcludedSelected: skippedSelectedExcluded } : {}),
      discovered: allDiscovered.length,
      fast: runFiles.length,
      uiMode,
      ui: uiRunFiles.length,
      ...(shardActive
        ? {
            shard: `${shardIndex}/${shardTotal}`,
            shardIndex,
            shardTotal,
            shardFast: selectedRunFiles.length,
            shardFiles: selectedRunFiles,
          }
        : {}),
      excluded: skippedByExclude.length,
      quarantined: totalQuarantinedCases,
      quarantinedCases: totalQuarantinedCases,
      quarantinedFiles: quarantinedFileCount,
      kernelQuarantinedCases,
      kernelVerdictQuarantinedCases,
      maxQuarantined: maxQuarantinedCases,
      maxQuarantinedCases,
      maxKernelVerdictQuarantinedCases,
      earliestExpiry,
      orphans: [],
      errors: [],
    }, null, 2))
  } else {
    const qNote = quarantinePath
      ? `, ${totalQuarantinedCases}/${maxQuarantinedCases} quarantined cases across ${quarantinedFileCount} files (${kernelQuarantinedCases} kernel/critical, ${kernelVerdictQuarantinedCases} legacy kernel verdict, earliest expiry ${earliestExpiry || 'n/a'})`
      : ''
    const shardNote = shardActive ? `, shard ${shardIndex}/${shardTotal}: ${selectedRunFiles.length} files` : ''
    const scopeNote = onlyFilesActive ? `, scoped: ${selectedRunFiles.length}/${onlyFiles.length} files` : ''
    const uiNote = uiMode === 'exclude'
      ? `, ${uiRunFiles.length} tests/ui not selected`
      : uiMode === 'include' ? ` incl. ${uiRunFiles.length} tests/ui` : `, ${backendRunFiles.length} backend not selected`
    console.log(
      `Fast-test inventory PASS: ${allDiscovered.length} discovered (${runFiles.length} ${uiMode === 'only' ? 'ui' : 'fast'}${uiNote}, ${skippedByExclude.length} excluded${qNote}${shardNote}${scopeNote}, 0 orphans)`,
    )
  }
  process.exit(0)
}

// LPT (longest-processing-time-first) scheduling: start the slowest suites first so long stragglers
// never land at the tail of the batch. Expected durations come from the host-side timing history
// (refreshed after every full run), then the checked-in seed `scripts/fast-test-timings.json`;
// unknown/new files are scheduled as if heavy (p90 estimate, or HEAVY_HINT_RE when no history).
const HEAVY_HINT_RE = /(?:v6-auth|v8-concurrency-12|v4-m4-surface-orchestration|ux-inventory-batch|ux-consent-sticky|ux-zero-persona-warn|ux-approval-scopes|ux-round0-stepper|r3-node-hardening|v8-seam2-docs-mock-exec|v8-phasea-overlap|ux-workflow-list|fix-project-tabs|v7-exec-throughput|gb-planner-wiring|realism-mono|product-paging|phase0-paging|contract-canary|oob-engine|crawl-paging|killswitch-nav|universal-browser-auth|bench-cred-dir|proto-pollute|probe-split|egress-admit|static-fp|fixture-timing|realistic-harness)/
const TIMINGS_SEED_PATH = resolve(repoRoot, 'scripts/fast-test-timings.json')
const liveTimingsMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-timings-live.mts')).href)
const liveTimings = liveTimingsMod.liveTimingsLocation(process.env)
const timingsDisabled = liveTimings.kind === 'disabled'
const timingsPath = liveTimings.kind === 'enabled' ? liveTimings.path : ''
function readTimingHistory(path) {
  let raw
  try {
    if (path) raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    if (err.code !== 'ENOENT') console.error(`WARN: test timing history ${path}: ${err.message}`)
  }
  const msMap = values => new Map(
    Object.entries(values ?? {}).filter(([, ms]) => Number.isFinite(ms) && ms >= 0),
  )
  return { files: msMap(raw?.files), cpuMs: msMap(raw?.cpuMs) }
}
function readTimingsFile(path) { return readTimingHistory(path).files }
const knownTimings = readTimingsFile(TIMINGS_SEED_PATH)
const { files: wallHistory, cpuMs: cpuHistory } = timingsDisabled
  ? { files: new Map(), cpuMs: new Map() }
  : liveTimingsMod.readLiveTimings(timingsPath)
for (const [file, ms] of wallHistory) knownTimings.set(file, ms)
const knownMs = [...knownTimings.values()].sort((a, b) => a - b)
const unknownEstimateMs = knownMs.length > 0 ? knownMs[Math.floor(knownMs.length * 0.9)] : 0
function expectedMs(file) {
  const known = knownTimings.get(file)
  if (known !== undefined) return known
  if (knownMs.length > 0) return unknownEstimateMs
  return HEAVY_HINT_RE.test(file) ? 1 : 0
}
const orderedRunFiles = [...selectedRunFiles].sort((a, b) => expectedMs(b) - expectedMs(a) || a.localeCompare(b))
// Per-file verdict manifest (scripts/lib/gate-file-manifest.mts): GATE_FILE_PLAN now, one GATE_FILE_VERDICT per file as
// it settles, `aborted` for unsettled files on exit / SIGTERM (fail-fast kill). On fd 2 so --json stdout stays one report.
const fileManifestMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/gate-file-manifest.mts')).href)
const fileManifest = fileManifestMod.createGateFileManifest(line => writeFdAllSync(2, `${line}\n`))
fileManifest.plan(orderedRunFiles)
fileManifestMod.installGateFileManifestTeardown(fileManifest, process)
// The run dir holding every sandbox (scripts/lib/test-run-dir.mts) goes on exit; on a signal, after the children are killed.
const runDirMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/test-run-dir.mts')).href)
runDirMod.installRunDirSignalTeardown()

// Optional 2-box pool sharding (`--pool` / `KOVO_FAST_TESTS_POOL=1`): splits discovered suites
// proportionally by live headroom across local + remote (e.g. kovo-worker-1), runs both shards
// concurrently, aggregates pass/fail counts & failing file names, and fails closed on any shard
// error. Cleanly falls back to local in CI or whenever SSH/remote node_modules are unavailable.
const poolRequested = process.env.FAST_TEST_POOL === '1' || process.env.FAST_TEST_POOL === 'true'
const isCiEnv = process.env.CI === 'true' || process.env.CI === '1'
const isPoolChild = process.env.KOVO_FAST_TESTS_POOL_CHILD === '1'
const poolExecPath = resolve(repoRoot, 'scripts/pool-exec.mjs')
const poolSchedulerPath = resolve(repoRoot, 'scripts/pool-scheduler.mjs')

function relPathInsideRepo(p) {
  if (!p) return ''
  // repoRoot is the real path; `p` may name the same folder through a link (macOS: /tmp -> /private/tmp).
  for (const abs of [resolve(p), ...(existsSync(p) ? [realpathSync(p)] : [])]) {
    const rel = relative(repoRoot, abs).split(sep).join(posix.sep)
    if (rel && !rel.startsWith('..') && !rel.startsWith('/')) return rel
  }
  return null
}

if (
  poolRequested &&
  !isCiEnv &&
  !isPoolChild &&
  !checkOnly &&
  !shardActive &&
  !onlyFilesActive &&
  orderedRunFiles.length >= 4 &&
  existsSync(poolExecPath) &&
  existsSync(poolSchedulerPath)
) {
  const relTestsDir = isDefaultTestsDir ? 'tests' : relPathInsideRepo(testsDirArg)
  const relQuarantine = quarantinePath ? relPathInsideRepo(quarantinePath) : ''
  const relBacklog = backlogPathArg ? relPathInsideRepo(backlogPathArg) : ''
  const relPrevQ = prevQuarantineArg ? relPathInsideRepo(prevQuarantineArg) : ''
  const allPathsShippable = relTestsDir !== null && relQuarantine !== null && relBacklog !== null && relPrevQ !== null

  if (allPathsShippable) {
    const poolExecMod = await import(pathToFileURL(poolExecPath).href)
    const poolSchedMod = await import(pathToFileURL(poolSchedulerPath).href)
    const { pipedChildExit } = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/exit-settled-spawn.mts')).href)
    const target = await poolExecMod.selectFastTestsPoolTarget({ env: process.env })
    if (!target.usePool) {
      if (!jsonOut) {
        console.error(`[run-fast-tests --pool] falling back to local (${target.reason})`)
      }
    } else {
      const split = poolExecMod.planPoolShards(orderedRunFiles, {
        localHeadroom: target.localHeadroom,
        remoteHeadroom: target.remoteHeadroom,
        expectedMs,
      })
      const poolTmpRoot = process.env.TMPDIR || tmpdir()
      const shardDir = mkdtempSync(join(poolTmpRoot, 'kovo-pool-shards-'))
      const tPoolStart = Date.now()
      try {
        const localListPath = join(shardDir, 'local-files.txt')
        const remoteListPath = join(shardDir, 'remote-files.txt')
        writeFileSync(localListPath, `${split.localFiles.join('\n')}\n`)
        writeFileSync(remoteListPath, `${split.remoteFiles.join('\n')}\n`)

        const commonArgs = ['--suites-only', '--json']
        if (relQuarantine) commonArgs.push('--quarantine', relQuarantine)
        if (relBacklog) commonArgs.push('--backlog', relBacklog)
        if (relPrevQ) commonArgs.push('--prev-quarantine', relPrevQ)
        if (forbidKernelVerdicts) commonArgs.push('--forbid-kernel-verdicts')
        if (process.env.FAST_TEST_NOW) commonArgs.push('--now', process.env.FAST_TEST_NOW)
        if (!isDefaultTestsDir) commonArgs.push('--tests-dir', relTestsDir)
        if (skipGitCapCheck) commonArgs.push('--skip-git-cap-check')
        if (uiMode === 'only') commonArgs.push('--ui-only')
        else if (uiMode === 'include') commonArgs.push('--include-ui')

        if (!jsonOut) {
          const lp = Math.round(split.localShare * 100)
          const rp = Math.round(split.remoteShare * 100)
          console.log(
            `Pool 2-box sharding: ${orderedRunFiles.length} suites -> ${target.localNode.name}=${split.localFiles.length} (~${lp}%), ${target.remoteNode.name}=${split.remoteFiles.length} (~${rp}%)`,
          )
        }

        const runLocalShardList = (listFile) =>
          new Promise((res) => {
            const t0 = Date.now()
            const childEnv = { ...process.env, KOVO_FAST_TESTS_POOL_CHILD: '1', KOVO_FAST_TESTS_POOL: '0' }
            const child = spawn('bash', ['scripts/run-fast-tests.sh', ...commonArgs, '--files-from', listFile], {
              cwd: repoRoot,
              env: childEnv,
              stdio: ['ignore', 'pipe', 'pipe'],
            })
            let out = ''
            let err = ''
            child.stdout?.on('data', (c) => { out += c })
            child.stderr?.on('data', (c) => { err += c })
            // The shard's own exit, not `close`: a server a warm test left behind holds the shard's stderr.
            void pipedChildExit(child).then((exit) => res({ exitCode: exit.kind === 'exited' ? exit.code : 1, stdout: out, stderr: exit.kind === 'spawn_error' ? `${err}\n${exit.message}` : err, wallSec: Number(((Date.now() - t0) / 1000).toFixed(1)) }))
          })

        const runRemoteShard = async () => {
          const t0 = Date.now()
          let out = ''
          let err = ''
          const remoteCmd = `bash scripts/run-fast-tests.sh ${commonArgs.map(poolSchedMod.shellQuote).join(' ')} --files-from "$KOVO_REMOTE_TMP/shard-files.txt"`
          const res = await poolExecMod.runPoolExec(
            {
              job: 'worker-gate',
              repoDir: repoRoot,
              remoteRepoDir: target.remoteRepoDir,
              node: target.remoteNode.name,
              caller: 'run-fast-tests-pool',
              extraFiles: [{ localPath: remoteListPath, remoteName: 'shard-files.txt' }],
              extraEnv: { KOVO_FAST_TESTS_POOL_CHILD: '1', KOVO_FAST_TESTS_POOL: '0' },
              env: process.env,
              stdout: { write: (c) => { out += String(c) } },
              stderr: { write: (c) => { err += String(c) } },
            },
            [remoteCmd],
          )
          return {
            ...poolExecMod.remoteShardOutcome(res),
            stdout: out,
            stderr: err,
            wallSec: Number(((Date.now() - t0) / 1000).toFixed(1)),
          }
        }

        const [localShardRes, rawRemoteShardRes] = await Promise.all([
          runLocalShardList(localListPath),
          runRemoteShard(),
        ])

        let remoteShardRes = rawRemoteShardRes
        const remoteNotRun = rawRemoteShardRes.kind === 'not_run' ? rawRemoteShardRes.detail : null
        if (remoteNotRun) {
          if (!jsonOut) {
            console.error(`[run-fast-tests --pool] remote ${target.remoteNode.name} ${remoteNotRun}; running remote shard locally`)
          }
          remoteShardRes = await runLocalShardList(remoteListPath)
        }

        // Each shard child wrote its own manifest to its stderr: adopt its verdicts; files it never settled are
        // written `aborted` by this process's exit teardown.
        for (const s of [localShardRes, remoteShardRes]) {
          try {
            fileManifest.adopt(s.stderr)
          } catch (err) {
            console.error(`WARN: pool shard file manifest unreadable (${err?.message ?? err}); its files are reported aborted`)
          }
        }
        const poolWallSec = Number(((Date.now() - tPoolStart) / 1000).toFixed(1))
        const agg = poolExecMod.aggregateFastTestShards(localShardRes, remoteShardRes, {
          expectedFiles: orderedRunFiles,
          meta: {
            localNode: target.localNode.name,
            remoteNode: remoteNotRun ? 'local(fallback)' : target.remoteNode.name,
            ...(remoteNotRun ? { remoteFallback: `${target.remoteNode.name} ${remoteNotRun}` } : {}),
            localShare: split.localShare,
            remoteShare: split.remoteShare,
            localFilesCount: split.localFiles.length,
            remoteFilesCount: split.remoteFiles.length,
            localWallSec: localShardRes.wallSec,
            remoteWallSec: remoteShardRes.wallSec,
            wallSec: poolWallSec,
          },
        })

        if (jsonOut) {
          writeStdoutSync(JSON.stringify({
            ok: agg.ok,
            scoped: false,
            wallSec: poolWallSec,
            discovered: allDiscovered.length,
            fast: agg.files.length,
            uiMode,
            ui: agg.files.filter(f => isUiTierFile(f.file)).length,
            passedFiles: agg.passedFiles,
            failedFiles: agg.failedFiles,
            staleEntries: agg.staleEntries,
            ledgerDrift: agg.ledgerDrift,
            flakyQuarantined: agg.flakyQuarantined,
            shardErrors: agg.shardErrors,
            excluded: skippedByExclude.length,
            quarantined: totalQuarantinedCases,
            quarantinedCases: totalQuarantinedCases,
            quarantinedFiles: quarantinedFileCount,
            kernelQuarantinedCases,
            maxQuarantined: maxQuarantinedCases,
            maxQuarantinedCases,
            totalTests: agg.totalTests,
            totalPass: agg.totalPass,
            totalFail: agg.totalFail,
            totalQuarantinedFail: agg.totalQuarantinedFail,
            totalSkip: agg.totalSkip,
            pool: agg.pool,
            files: agg.files,
          }, null, 2))
        } else {
          const qSummaryNote = quarantinePath
            ? `, ${totalQuarantinedCases}/${maxQuarantinedCases} quarantined cases in ${quarantinedFileCount} files`
            : ''
          console.log(
            `\nFast-test summary [pool 2-box] (${poolWallSec}s; local=${localShardRes.wallSec}s, remote=${remoteShardRes.wallSec}s): ` +
              `${agg.passedFiles}/${orderedRunFiles.length} files passed, ${agg.failedFiles.length} failed` +
              ` (${agg.totalPass}/${agg.totalTests} cases passed, ${agg.totalFail} unlisted fail, ${agg.totalQuarantinedFail} quarantined fail, ${agg.totalSkip} skipped${qSummaryNote})`,
          )
          if (agg.failedFiles.length > 0) {
            console.log('\nFailing test files (unlisted failures):')
            for (const r of agg.failedFiles) {
              console.log(`  FAIL [${r.node}] ${r.file} (${r.fail} unlisted / ${r.tests} cases, ${r.ms}ms) — ${r.reason || ''}`)
            }
          }
          if (agg.shardErrors.length > 0) {
            console.error('\nFAIL: pool shard error(s):')
            for (const e of agg.shardErrors) console.error(`  - ${e}`)
          }
          if (agg.staleEntries.length > 0) {
            console.log(`\nStale quarantine entries (${agg.staleEntries.length}):`)
            for (const s of agg.staleEntries) console.log(`  STALE ${s.message}`)
          }
          if (agg.ledgerDrift.length > 0) {
            console.error(`\nFAIL: benchmarks/results/ drift detected (${agg.ledgerDrift.length} change(s)):`)
            for (const d of agg.ledgerDrift) console.error(`  - ${d}`)
          }
        }
        if (agg.exitCode === 75) console.error('[run-fast-tests --pool] a shard hit a transport fault with no failing test: no verdict (exit 75)')
        process.exit(agg.exitCode)
      } finally {
        rmSync(shardDir, { recursive: true, force: true })
      }
    }
  } else if (!jsonOut) {
    console.error('[run-fast-tests --pool] falling back to local (paths outside repo root)')
  }
}

// Scheduling facts (warm admission, LPT/affected-first order, OS wall clock). Partial script copies (e.g. gate fixture
// repos) may lack the helper: degrade loudly to one isolated process per file rather than crash.
const SCHED_HELPER_PATH = resolve(repoRoot, 'scripts/lib/fast-test-batches.mjs')
const batchMod = existsSync(SCHED_HELPER_PATH) ? await import(pathToFileURL(SCHED_HELPER_PATH).href) : null
if (!batchMod && orderedRunFiles.length > 0) {
  console.error('WARN: scripts/lib/fast-test-batches.mjs not found; warm pool and affected-first ordering disabled (one process per file)')
}
// Outer OS wall clock per isolated child (`timeout --kill-after`): a sync hang swallows SIGTERM, a dead runner watches nothing.
const wallClock = (args, ms) => batchMod?.osWallClockCommand(process.execPath, args, ms) ?? { file: process.execPath, args, timeoutMs: ms }
const wallClockTimedOut = (err, cmd) => (batchMod ? batchMod.isWallClockTimeout(err, cmd.wrapped) : Boolean(err && err.killed))
if (batchMod && !batchMod.resolveOsTimeoutBin()) console.error('WARN: no coreutils `timeout` on PATH; sync-hung test children may hang')
// Optional helpers (partial script copies in fixture repos may lack them; degrade loudly, never crash):
// run-fast-tests.mjs = flake retry + host-wide test slots; lib/fast-test-spawn.mts =
// detached process-group child spawn (group SIGTERM -> SIGKILL on timeout, lingering grandchildren reaped).
const FLAKE_HELPER_PATH = resolve(repoRoot, 'scripts/run-fast-tests.mjs')
const flakeMod = existsSync(FLAKE_HELPER_PATH) ? await import(pathToFileURL(FLAKE_HELPER_PATH).href) : null
const SPAWN_HELPER_PATH = resolve(repoRoot, 'scripts/lib/fast-test-spawn.mts')
const spawnMod = existsSync(SPAWN_HELPER_PATH) ? await import(pathToFileURL(SPAWN_HELPER_PATH).href) : null
if (!spawnMod) console.error('WARN: scripts/lib/fast-test-spawn.mts not found; test children are not process-group killed')
// lib/fast-test-cpu.mts: per-isolated-child CPU time -> the GATE_FILE_CPU_MS line (fleet-cpu-profile.mts).
const CPU_HELPER_PATH = resolve(repoRoot, 'scripts/lib/fast-test-cpu.mts')
const cpuMod = existsSync(CPU_HELPER_PATH) ? await import(pathToFileURL(CPU_HELPER_PATH).href) : null
// lib/contended-timeout-retry.mts: timed-out files that ran alone on a loaded host re-run once at concurrency=1.
const CONTENDED_HELPER_PATH = resolve(repoRoot, 'scripts/lib/contended-timeout-retry.mts')
const contendedMod = existsSync(CONTENDED_HELPER_PATH) ? await import(pathToFileURL(CONTENDED_HELPER_PATH).href) : null
// lib/fast-test-hang-classifier.mts classifyFileRun: the one wall-cap verdict (TEST_TIMEOUT / OPEN_HANDLE_HANG) of both runners.
const { classifyFileRun, whileRunning } = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-hang-classifier.mts')).href)
const testSlots = flakeMod && (orderedRunFiles.length > 0 || filesStreamToken) ? flakeMod.createHostTestSlotPool(process.env) : null
const effectiveJobs = filesStreamToken || orderedRunFiles.length > 0
  ? Math.min(uiMode === 'only' ? uiJobs : jobs, filesStreamToken ? Infinity : orderedRunFiles.length)
  : 1
// Created before planning and the bundle build, so its first CPU window has usually closed when the pool starts.
const liveSlots = flakeMod
  ? flakeMod.createLiveSlotSizer({ ceiling: effectiveJobs, live: process.env.FAST_TEST_JOBS_LIVE === 'true' })
  : () => effectiveJobs
// Warm forked runner pool (lib/fast-test-worker-pool.mts): the ONE default executor for every file whose static
// mutations the driver contains per file (warmEligibility). KOVO_WARM_POOL=0 runs every file isolated (isolated
// reference comparison only); --update-timings-seed always records isolated walls.
const WARM_POOL_PATH = resolve(repoRoot, 'scripts/lib/fast-test-worker-pool.mts')
const warmMod = batchMod && process.env.KOVO_WARM_POOL !== '0' && process.env.FAST_TEST_UPDATE_TIMINGS_SEED !== '1' &&
  existsSync(WARM_POOL_PATH) ? await import(pathToFileURL(WARM_POOL_PATH).href) : null
let warmPool = null // opened by the first warm unit, closed once the unit pool drains
const openWarmPool = () => (warmPool ??= warmMod.createWarmRunnerPool({
  heapRecycleBytes: warmMod.FAST_TEST_WORKER_HEAP_RECYCLE_BYTES, sandboxRoot: process.env.TMPDIR || tmpdir(),
  repoGuardImports: [batchMod.repoGuardPreloadHref(repoRoot)],
}))
// One test child under a host-wide slot: resolves { err (execFile-shaped), stdout, stderr, stuck,
// ms (spawn -> child exit: excludes slot wait and group teardown) }. `stuckMs`: spawnTestChild's stuck limit, or null.
// `weight` = host slots (cores) the child holds, claimed all-or-none: testWeight over its CPU/wall history.
// Host history is keyed by default-suite paths; --tests-dir children stay at weight 1.
const testWeight = file =>
  (isDefaultTestsDir && flakeMod?.testSlotWeight({ cpuMs: cpuHistory.get(file), wallMs: wallHistory.get(file) })) || 1
// Nested parallel work inside a test child (a nested runner, resolveFastTestJobs) sizes to the slots the child holds.
const testChildJobsEnv = file => flakeMod?.testChildJobsEnv(testWeight(file)) ?? {}
// `host` (lib/flake-ledger-sink.mts FlakeRowHost via run-fast-tests.mjs sampleFlakeRowHost): this host, its load1 when
// the child finished, and the child's slot wait / host-wide slots held / slot total at spawn -- the block every
// flake-ledger row of this file carries. A checkout without the helper writes no flake rows, so `host` is null there.
const childHostOf = slot =>
  flakeMod ? flakeMod.sampleFlakeRowHost(slot ?? { slotWaitMs: 0, slotsHeld: 0, slotsTotal: 0 }) : null
async function runTestChild(cmd, env, maxOutputBytes, stuckMs, weight) {
  const slot = testSlots ? await testSlots.acquire(weight) : null
  try {
    const out = spawnMod
      ? await spawnMod.spawnTestChild(cmd.file, cmd.args, { env, timeoutMs: cmd.timeoutMs, maxOutputBytes, stuckMs })
      : await runPlainChild(cmd, env, maxOutputBytes)
    return { ...out, host: childHostOf(slot) }
  } finally {
    slot?.release()
  }
}
function runPlainChild(cmd, env, maxOutputBytes) {
  const t0 = Date.now()
  return new Promise(res => execFile(cmd.file, cmd.args, { env, timeout: cmd.timeoutMs, maxBuffer: maxOutputBytes },
    (err, stdout, stderr) => res({ err, stdout, stderr, ms: Date.now() - t0, stuck: null })))
}
// KOVO_FAST_TEST_BATCH_SEED overrides the timing seed (LPT order; --shard packing reads it above).
const batchSeedOverride = (process.env.FAST_TEST_BATCH_SEED || '').trim()
const seedTimings = readTimingsFile(batchSeedOverride ? resolve(batchSeedOverride) : TIMINGS_SEED_PATH)
const useSeedForBatching = isDefaultTestsDir || Boolean(batchSeedOverride)
// Non-failing seed coverage warning: unseeded files are guessed (p90 for LPT order, median for shard
// packing), so low coverage silently degrades scheduling. Refresh with --update-timings-seed.
const SEED_COVERAGE_WARN_RATIO = 0.8
if (useSeedForBatching && process.env.FAST_TEST_UPDATE_TIMINGS_SEED !== '1' && runFiles.length > 0) {
  const seeded = runFiles.filter(f => seedTimings.has(f)).length
  if (seeded / runFiles.length < SEED_COVERAGE_WARN_RATIO) {
    console.error(
      `WARN: timing seed covers ${seeded}/${runFiles.length} selected-mode files (${Math.round((100 * seeded) / runFiles.length)}% < ` +
        `${SEED_COVERAGE_WARN_RATIO * 100}%); refresh it with scripts/lib/fast-test-timings-refresh.mts or --update-timings-seed (scheduling only, never pass/fail)`,
    )
  }
}
// Host-side list of files that failed warm (or tripped the isolation trap) but passed isolated (entries expire after
// LEARNED_ISOLATE_TTL_DAYS). Disabled with KOVO_FAST_TEST_TIMINGS=0 and for --tests-dir.
const LEARNED_ISOLATE_TTL_DAYS = 14
const learnedIsolatePath = !timingsDisabled && timingsPath && isDefaultTestsDir
  ? join(dirname(timingsPath), 'fast-test-warm-isolate.json')
  : ''
function readLearnedIsolateFile(path) {
  try {
    const raw = JSON.parse(readFileSync(path, 'utf8'))
    const files = raw && typeof raw.files === 'object' && raw.files ? raw.files : {}
    return new Map(
      Object.entries(files).filter(
        ([, day]) => isValidIsoDate(day) && diffCalendarDays(todayStr, day) <= LEARNED_ISOLATE_TTL_DAYS,
      ),
    )
  } catch {
    return new Map()
  }
}
const learnedIsolate = learnedIsolatePath && warmMod ? readLearnedIsolateFile(learnedIsolatePath) : new Map()
const testFileAbs = file => (isDefaultTestsDir ? join(repoRoot, file) : join(testsDirAbs, file.replace(/^tests\//, '')))
const repoGuards = warmMod && isDefaultTestsDir && (orderedRunFiles.length > 1 || filesStreamToken)
  ? await batchMod.fastTestRepoGuards(repoRoot)
  : new Set()
// One executor decision per file: warm (with its process affinity) or isolated (with the reason). warmEligibility over
// the source facts (fast-test-batches.mjs warmSourceFacts) plus UI tier, kernel/critical tags, learned interference.
const classByFile = new Map()
function classifyFile(f) {
  if (!warmMod) {
    classByFile.set(f, { kind: 'isolated', reason: 'warm-pool-disabled' })
    return
  }
  let source = null
  try {
    source = readFileSync(testFileAbs(f), 'utf8')
  } catch {
    source = null // unreadable: warmEligibility keeps it isolated, where the isolated run reports it
  }
  const w = warmMod.warmEligibility({
    ...batchMod.warmSourceFacts({ file: f, source, repoGuardMember: repoGuards.has(f) }),
    uiTier: isUiTierFile(f),
    kernelOrCritical: isKernelOrCriticalTestFile(f) || readTestFileTags(resolve(testFileAbs(f))).kernel,
    learnedIsolate: learnedIsolate.has(f),
  })
  classByFile.set(f, w.kind === 'warm' ? { kind: 'warm', affinity: w.affinity } : { kind: 'isolated', reason: w.reason })
}
orderedRunFiles.forEach(classifyFile)

// Affected-first: test files matching paths changed vs the merge base with main (plus uncommitted
// and untracked paths) jump to the front of the queue so real regressions surface first.
const affectedFiles = []
let changedPaths = null
if (batchMod && process.env.FAST_TEST_AFFECTED_FIRST !== '0' && isDefaultTestsDir && (orderedRunFiles.length > 1 || filesStreamToken)) {
  const gitLines = args => {
    try {
      return execFileSync('git', args, { cwd: repoRoot, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 10_000 })
        .split(/\r?\n/)
        .filter(Boolean)
    } catch {
      return []
    }
  }
  const base = (process.env.FAST_TEST_AFFECTED_BASE || 'main').trim() || 'main'
  changedPaths = new Set([
    ...gitLines(['diff', '--name-only', `${base}...HEAD`]),
    ...gitLines(['diff', '--name-only', 'HEAD']),
    ...gitLines(['ls-files', '--others', '--exclude-standard']),
  ])
}
const affectedSet = new Set()
let warmFileCount = 0
// Plan one delivery (the selection, or one streamed batch) into units; the pool orders units across deliveries.
function planUnits(files) {
  const affected = changedPaths && files.length > 0 ? batchMod.detectAffectedTestFiles([...changedPaths], files) : []
  for (const f of affected) affectedSet.add(f)
  affectedFiles.push(...affected)
  const units = batchMod
    ? batchMod.planFastTestUnits({
        files,
        classOf: f => classByFile.get(f),
        expectedMs: f => (batchSeedOverride && seedTimings.has(f) ? seedTimings.get(f) : expectedMs(f)),
        affected,
      })
    : files.map(f => ({ kind: 'isolated', reason: 'helper-missing', files: [f], expectedMs: expectedMs(f), affected: false }))
  warmFileCount += units.filter(u => u.kind === 'warm').length
  return units
}
const plannedUnits = planUnits(orderedRunFiles)

// Build the SSR/client bundle once, up front, when any selected suite would otherwise lazily run
// `npm run build` itself: N UI suites racing concurrent `vite build`s into the same build/ dir
// corrupt each other's output (seen: missing <header> in fix-project-tabs on a fresh worktree).
const BUILD_ON_DEMAND_RE = /\['run', 'build'\]/
function prebuildFor(files) {
  if (existsSync(join(repoRoot, 'build/server/server.js')) && existsSync(join(repoRoot, 'build/client'))) return
  const needsBuild = files.filter(f => {
    try {
      const abs = isDefaultTestsDir ? join(repoRoot, f) : join(testsDirAbs, f.replace(/^tests\//, ''))
      return BUILD_ON_DEMAND_RE.test(readFileSync(abs, 'utf8'))
    } catch {
      return false
    }
  })
  if (needsBuild.length > 0) {
    const tBuild = Date.now()
    try {
      execFileSync('npm', ['run', 'build'], { cwd: repoRoot, stdio: ['ignore', 'pipe', 'pipe'] })
      console.error(`Prebuilt build/ once for ${needsBuild.length} UI suite(s) (${Date.now() - tBuild}ms)`)
    } catch (err) {
      console.error(`WARN: up-front 'npm run build' failed (${String(err?.message || err).split('\n')[0]}); UI suites will report it`)
    }
  }
}
// A --json stream (pre-enqueue shard) attests its files on a checkout nobody prebuilt: every build-artifact consumer
// gets the bundle first (a consumer that skips without it would attest nothing). A failed build is the report.
const streamBundle = jsonOut && filesStreamToken
  ? await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-stream-bundle.mts')).href)
  : null
async function buildFor(files) {
  if (!streamBundle) return prebuildFor(files)
  await streamBundle.buildBundleFor(repoRoot, files)
}
// A run that ends without its per-file report: exit 1, and only a failed bundle build is a (refused) report of its own.
function failRun(err) {
  if (streamBundle && err instanceof streamBundle.BundleBuildError) {
    writeStdoutSync(JSON.stringify({ ok: false, errors: [err.message] }))
  } else console.error(`FAIL: fast-test pool: ${err?.message ?? err}`)
  process.exit(1)
}
streamBundle?.dropForeignBundle(repoRoot)
await buildFor(orderedRunFiles).catch(failRun)

const qBanner = quarantinePath
  ? `, ${totalQuarantinedCases}/${maxQuarantinedCases} quarantined cases in ${quarantinedFileCount} files`
  : ''
const shardBanner = shardActive ? `shard ${shardIndex}/${shardTotal}: ${selectedRunFiles.length}/` : ''
const uiSelectedCount = orderedRunFiles.filter(f => isUiTierFile(f)).length
// KOVO_TEST_ORDER_SEED rotates the order of equal-priority units (and so which files share a warm process).
const orderSeed = (process.env.KOVO_TEST_ORDER_SEED || '').trim() || null
const poolSchedule = {
  ceiling: effectiveJobs,
  liveSlots,
  orderSeed,
}
if (!jsonOut) {
  if (onlyFilesActive) {
    const streamNote = filesStreamToken ? ' + streamed batches' : ''
    const exclNote = skippedSelectedExcluded.length > 0
      ? `, ${skippedSelectedExcluded.length} excluded (${skippedSelectedExcluded.join(', ')})`
      : ''
    console.log(
      `Scoped fast-test run: ${selectedRunFiles.length}/${onlyFiles.length} file(s) selected${streamNote}${exclNote} ` +
        `(skipped full ${runFiles.length}-suite corpus${qBanner}; concurrency=${effectiveJobs})`,
    )
  } else {
    console.log(
      `Discovered ${allDiscovered.length} test files (${shardBanner}${runFiles.length} ${uiMode === 'only' ? 'tests/ui Playwright' : 'fast zero-LLM'}` +
        `${uiMode === 'include' ? ` incl. ${uiRunFiles.length} tests/ui` : ''}, ${skippedByExclude.length} excluded, ` +
        `${skippedByTier.length} ${uiMode === 'only' ? 'backend' : 'tests/ui'} not selected${qBanner}, 0 orphans; ` +
        `concurrency=${effectiveJobs}${uiSelectedCount > 0 ? `, ui<=${uiJobs}` : ''})`,
    )
  }
  if (warmFileCount > 0 || affectedFiles.length > 0) {
    console.log(
      `Scheduling: ${warmFileCount} warm, ${orderedRunFiles.length - warmFileCount} isolated; ` +
        `affected-first: ${affectedFiles.length} file(s)${orderSeed === null ? '' : `; order seed ${orderSeed}`}`,
    )
  }
}

const tStart = Date.now()
const preferredTmpRoot = process.env.TMPDIR || undefined

// Snapshot benchmarks/results (the gitignored local default ledger root of scripts/bench-ledger.ts) before fast
// tests execute so any test that leaks ledger/result files into the real checkout fails the gate immediately (R3-02).
function snapshotBenchResultsState() {
  const statusLines = []
  try {
    const out = execFileSync('git', ['status', '--porcelain', '--ignored', '-uall', '--', 'benchmarks/results'], {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
    for (const line of out.split(/\r?\n/)) {
      const trimmed = line.trimEnd()
      if (trimmed) statusLines.push(trimmed)
    }
    statusLines.sort()
  } catch {
    // Non-git directory: fall back to filesystem inventory below.
  }

  const fileFingerprints = new Map()
  const resultsRoot = resolve(repoRoot, 'benchmarks/results')
  function walkResults(dirAbs) {
    if (!existsSync(dirAbs)) return
    const entries = readdirSync(dirAbs, { withFileTypes: true })
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      const full = join(dirAbs, entry.name)
      if (entry.isDirectory()) {
        walkResults(full)
      } else if (entry.isFile()) {
        const st = statSync(full)
        const rel = relative(repoRoot, full).split(sep).join(posix.sep)
        fileFingerprints.set(rel, `${st.size}:${Math.trunc(st.mtimeMs)}`)
      }
    }
  }
  walkResults(resultsRoot)
  return { statusLines, fileFingerprints }
}

function diffBenchResultsState(before, after) {
  const drift = []
  const beforeStatusSet = new Set(before.statusLines)
  const afterStatusSet = new Set(after.statusLines)
  for (const line of after.statusLines) {
    if (!beforeStatusSet.has(line)) drift.push(`status added: ${line}`)
  }
  for (const line of before.statusLines) {
    if (!afterStatusSet.has(line)) drift.push(`status removed: ${line}`)
  }
  const seenFiles = new Set([...before.fileFingerprints.keys(), ...after.fileFingerprints.keys()])
  for (const rel of [...seenFiles].sort()) {
    const prev = before.fileFingerprints.get(rel)
    const next = after.fileFingerprints.get(rel)
    if (prev === next) continue
    if (prev === undefined) {
      drift.push(`file created: ${rel}`)
    } else if (next === undefined) {
      drift.push(`file removed: ${rel}`)
    } else {
      drift.push(`file modified: ${rel}`)
    }
  }
  return drift
}

const benchResultsBefore = snapshotBenchResultsState()

function formatFailureDiagnostic(rawError) {
  if (!rawError) return ''
  const lines = String(rawError)
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean)
    .slice(0, 3)
  if (lines.length === 0) return ''
  const joined = lines.join('\n')
  return joined.length > 300 ? `${joined.slice(0, 297)}...` : joined
}

function extractMultilineTapErrors(tapText) {
  const lines = tapText.split(/\r?\n/)
  const out = []
  let i = 0
  while (i < lines.length) {
    const resM = /^((?:    )*)not ok \d+(?: - (.*))?$/.exec(lines[i])
    if (!resM) {
      i += 1
      continue
    }
    let type = 'test'
    let failureType = ''
    let errorLines = []
    if (i + 1 < lines.length && /^(\s+)---$/.test(lines[i + 1])) {
      const yamlIndent = /^(\s+)---$/.exec(lines[i + 1])[1]
      const blockPrefix = `${yamlIndent}  `
      i += 2
      let inErrorBlock = false
      while (i < lines.length && lines[i] !== `${yamlIndent}...`) {
        const yLine = lines[i]
        if (inErrorBlock) {
          if (yLine.startsWith(blockPrefix) || yLine.trim() === '') {
            const txt = yLine.trim()
            if (txt && errorLines.length < 4) errorLines.push(txt)
            i += 1
            continue
          }
          inErrorBlock = false
        }
        if (yLine.startsWith(yamlIndent)) {
          const trimmed = yLine.slice(yamlIndent.length)
          const tm = /^type:\s*'?([^']+)'?$/.exec(trimmed)
          if (tm) type = tm[1].trim()
          const fm = /^failureType:\s*'?([^']+)'?$/.exec(trimmed)
          if (fm) failureType = fm[1].trim()
          const em = /^error:\s*(.*)$/.exec(trimmed)
          if (em) {
            const val = em[1].trim()
            if (val === '|-' || val === '|' || val === '>-' || val === '>') {
              inErrorBlock = true
            } else if (val) {
              errorLines = [val.replace(/^['"]|['"]$/g, '').trim()]
            }
          }
        }
        i += 1
      }
    }
    if (failureType !== 'subtestsFailed' && type !== 'suite') {
      out.push(formatFailureDiagnostic(errorLines.join('\n')))
    }
    i += 1
  }
  return out
}

function enrichTapFailureErrors(parsed, tapText) {
  const failing = parsed.cases.filter(c => c.status === 'fail')
  if (failing.length === 0 || failing.every(c => c.error && c.error.trim())) return
  const extracted = extractMultilineTapErrors(tapText)
  for (let i = 0; i < failing.length; i += 1) {
    if (!failing[i].error && extracted[i]) {
      failing[i].error = extracted[i]
    }
  }
}
function evaluateFileExecution(file, execRes) {
  const qMap = quarantinedByFile.get(file) || new Map()
  const { parsed, tapText, err, ms, cpuMs, timedOut, stderrSnippet } = execRes
  const failingCases = parsed.cases.filter(c => c.status === 'fail')
  const passingCases = parsed.cases.filter(c => c.status === 'pass')
  const skippedCases = parsed.cases.filter(c => c.status === 'skipped' || c.status === 'todo')
  const passingSet = new Set(passingCases.map(c => c.name))
  // A skipped describe block hides the names of its cases, so it is no evidence that a quarantined case is gone.
  const observedSet = new Set(parsed.cases.filter(c => c.type !== 'suite' || c.status !== 'skipped').map(c => c.name))

  const unlistedFailures = []
  const quarantinedFailures = []
  for (const c of failingCases) {
    if (qMap.has(c.name)) {
      quarantinedFailures.push(c)
    } else {
      unlistedFailures.push(c)
    }
  }
  unlistedFailures.push(...(requiredBrowser?.missingBrowserFailures(parsed.cases, file) ?? []))

  // A kill at a limit (stuck, or the outer wall cap) is a timing verdict (classifyFileRun), first in the FAIL reason even
  // when a case failed before it: a starved child's assertion (`null !== 0`) never names the timeout, so the verdict line
  // then names the cases that failed first. The cases the kill interrupted follow the limit (whileRunning). Otherwise
  // catch file-level crashes, syntax errors, or post-test unhandled rejections that did not emit a matching leaf failure.
  if (timedOut) {
    const stop = execRes.stuck ?? { limitMs: FILE_WALL_MS, text: `${FILE_WALL_MS / 1000}s wall cap` }
    const text = `${stop.text}${whileRunning(tapText, repoRoot)}`
    const timeoutSec = Math.round(stop.limitMs / 1000)
    const exit = { kind: 'timed_out', detail: text }
    const verdict = failingCases.length > 0
      ? classifyFileRun({ file, tapText, exit, openHandles: [], timeoutSec })
      : null
    unlistedFailures.unshift({
      name: '<timeout>',
      status: 'fail',
      failureType: 'timeout',
      location: file,
      error: `TIMEOUT (>${timeoutSec}s) ${verdict ? verdict.line : `killed at the ${text}`}`,
    })
  } else if (err && failingCases.length === 0) {
    unlistedFailures.push({
      name: '<process-error>',
      status: 'fail',
      failureType: 'processError',
      location: file,
      error: stderrSnippet || `exit ${err.code ?? 1}`,
    })
  } else if (err && unlistedFailures.length === 0 && quarantinedFailures.length === 0) {
    unlistedFailures.push({
      name: '<process-error>',
      status: 'fail',
      failureType: 'processError',
      location: file,
      error: stderrSnippet || `exit ${err.code ?? 1}`,
    })
  }

  const nowPassingQuarantined = []
  const missingQuarantined = []
  for (const [testName, entry] of qMap) {
    if (passingSet.has(testName)) {
      nowPassingQuarantined.push(entry)
    } else if (!observedSet.has(testName) && !timedOut && observedSet.size > 0) {
      missingQuarantined.push(entry)
    }
  }

  let reason = ''
  if (unlistedFailures.length > 0) {
    const first = unlistedFailures[0]
    const errInline = first.error ? first.error.replace(/\s+/g, ' ').trim() : ''
    if (errInline) {
      const nameCap = Math.min(first.name.length, 90)
      const shortName = first.name.length > nameCap ? `${first.name.slice(0, nameCap - 1)}…` : first.name
      reason = `${shortName} — ${errInline}`.slice(0, 260)
    } else {
      reason = first.name.slice(0, 180)
    }
  }

  return {
    file,
    ok: unlistedFailures.length === 0,
    ms,
    cpuMs,
    timedOut,
    killed: timedOut && failingCases.length === 0 ? { cpuMs: execRes.stuck?.cpuMs ?? null } : null,
    tests: parsed.cases.length || parsed.summary.tests,
    pass: passingCases.length,
    fail: unlistedFailures.length,
    quarantinedFail: quarantinedFailures.length,
    skipped: skippedCases.length,
    todo: skippedCases.filter(c => c.status === 'todo').length,
    skippedNames: skippedCaseNames(parsed.cases),
    unlistedFailures,
    quarantinedFailures,
    nowPassingQuarantined,
    missingQuarantined,
    passingSet,
    reason,
  }
}

// A test file skipped on an enforced gate unit cache hit: a PASS that ran nothing (no timings, no cases, no flake row).
function unitCacheHitResult(file) {
  return {
    file, ok: true, ms: 0, cpuMs: null, timedOut: false, tests: 0, pass: 0, fail: 0, quarantinedFail: 0, skipped: 0,
    unlistedFailures: [], quarantinedFailures: [], nowPassingQuarantined: [], missingQuarantined: [],
    passingSet: new Set(), reason: '', mode: 'unit-cache-hit', host: null,
  }
}

// GATE-HOST-ISOLATION: a suite child's TMPDIR, data dir, state root and every state override env live in its own
// prepareHermeticTestDir sandbox (`/tmp/kr-*/kf-*`), short-rooted like the scoped runner's (`ks-`) and the warm pool's (`kw-`), so
// a base re-run sees the paths the gate saw. The runner's own bookkeeping (flake ledger) keeps the real state dir.
function runOneRaw(file, attempt) {
  const absFile = isDefaultTestsDir ? file : join(testsDirAbs, file.replace(/^tests\//, ''))
  const sandboxDir = prepareHermeticTestDir(testSandboxRoot(absFile, preferredTmpRoot), 'kf-')
  const tapPath = join(sandboxDir, 'r.tap')
  const uiFile = isUiTierFile(file)
  const extraEnv = { ...testChildJobsEnv(file) }
  if (!uiFile && !allowBackendChromium) extraEnv.PLAYWRIGHT_BROWSERS_PATH = NO_CHROMIUM_SENTINEL
  // A runner nested inside a backend suite inherits the sentinel; UI suites must still find Chromium.
  if (uiFile && process.env.PLAYWRIGHT_BROWSERS_PATH === NO_CHROMIUM_SENTINEL) extraEnv.PLAYWRIGHT_BROWSERS_PATH = undefined
  const cpu = cpuMod?.fastTestCpuProbe(sandboxDir)
  const env = buildHermeticTestEnv(sandboxDir, { extraEnv: { ...extraEnv, ...cpu?.env } })
  const args = buildHermeticNodeTestArgs(absFile, [
    ...(cpu?.importArgs ?? []),
    ...(uiFile ? [`--test-timeout=${UI_TEST_TIMEOUT_MS}`] : []),
    '--test-force-exit',
    `--test-reporter-destination=${tapPath}`,
  ])
  const start = gateUnits?.startTestUnit({ name: file, argv: args, env, tempRoots: [sandboxDir], inputs: [], runs: [] }, attempt) ?? null
  if (start?.kind === 'skip') {
    removeTestSandboxDir(sandboxDir)
    return Promise.resolve({ unitCacheHit: true })
  }
  const unit = start?.unit ?? null
  const cmd = wallClock(args, FILE_WALL_MS)
  const stuckMs = uiFile ? null : FILE_STUCK_MS
  return runTestChild(cmd, { ...env, ...unit?.env }, 8 * 1024 * 1024, stuckMs, testWeight(file)).then(({ err, stdout, stderr, ms, host, stuck }) => {
    const tapText = existsSync(tapPath) ? readFileSync(tapPath, 'utf8') : ''
    const cpuMs = cpu?.readCpuMs() ?? null
    removeTestSandboxDir(sandboxDir)
    const parsed = parseTapOutput(tapText, repoRoot)
    enrichTapFailureErrors(parsed, tapText)
    const errLine = `${stderr || ''}\n${stdout || ''}`
      .split(/\r?\n/)
      .map(l => l.trim())
      .find(l => /^(Error:|TypeError:|ReferenceError:|SyntaxError:|AssertionError|ERR_)/.test(l))
    const timedOut = wallClockTimedOut(err, cmd)
    return { parsed, tapText, err, ms, cpuMs, timedOut, stuck, stderrSnippet: (errLine || '').slice(0, 140), host, unit }
  })
}

// An isolated file's result carries its child's host block: a flake row of it (overlap or contended retry) needs one.
// `attempt` (gate-unit-cache.mts UnitAttempt): only a 'first' attempt's PASS is ever recorded by the shadow cache.
async function runOne(file, attempt) {
  const raw = await runOneRaw(file, attempt)
  if (raw.unitCacheHit) return unitCacheHitResult(file)
  const r = evaluateFileExecution(file, raw)
  raw.unit?.finish({ pass: r.ok && r.missingQuarantined.length === 0, wallMs: raw.ms, attempt })
  return { ...r, host: raw.host }
}

// ONE unit pool (scripts/lib/fast-test-file-stream.mts) over the selection or, with --files-stream, the head plus every
// batch the merge-gate coordinator streams in. A warm file the warm run cannot settle re-queues as an isolated unit at
// the FRONT of the queue. Streamed runs fail fast: the first failure pauses the pool (a --json stream first finishes
// every delivered file: its report names every failure), its isolated flake retry runs with zero neighbours, and only a
// real failure stops the stream.
const poolMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-file-stream.mts')).href)
const isUiUnit = unit => unit.files.some(f => isUiTierFile(f))
function noteAffectedFailure(r) {
  if (jsonOut || r.ok || !affectedSet.has(r.file)) return
  console.error(`[affected-first] FAIL ${r.file} at +${((Date.now() - tStart) / 1000).toFixed(1)}s — ${r.reason}`)
}
// One warm file: accepted only when the warm run completed untrapped with every failure attributed to a TAP case, and
// that TAP evaluates to a clean pass (case-level quarantine applied exactly as for an isolated run); otherwise it
// re-runs isolated at the front of the queue (authoritative). A warm failure that passes isolated is RED telemetry
// (WARM_FALLBACK_RED) and learned host-side, never a silent green.
// Warm files the isolated path settled (trap hits, red fallbacks): learned host-side so later runs isolate them up front.
const warmLearned = []
// An attributed warm result judged exactly as an isolated run's TAP (case-level quarantine applied); null otherwise.
function judgeWarm(file, v) {
  if (v.kind !== 'attributed') return null
  const parsed = parseTapOutput(v.warm.tap, repoRoot)
  enrichTapFailureErrors(parsed, v.warm.tap)
  return evaluateFileExecution(file, {
    parsed, tapText: v.warm.tap, err: null, ms: v.warm.wallMs, cpuMs: v.warm.cpuMs, timedOut: false, stderrSnippet: '',
  })
}
const warmPasses = r => r !== null && r.ok && r.missingQuarantined.length === 0
async function runWarmUnit(unit, slot) {
  const file = unit.files[0]
  const extraEnv = { ...testChildJobsEnv(file) }
  if (!allowBackendChromium) extraEnv.PLAYWRIGHT_BROWSERS_PATH = NO_CHROMIUM_SENTINEL
  // GATE-CACHE S2b-3: a warm file is one traced shadow unit of its runner process (lib/fast-test-warm-units.mts).
  const gate = gateUnits
    ? { kind: 'shadow', session: gateUnits, root: repoRoot, name: file,
        pass: w => warmPasses(judgeWarm(file, warmMod.warmVerdict(w))) }
    : { kind: 'untraced' }
  const limits = { stuckMs: FILE_STUCK_MS, wallMs: FILE_WALL_MS }
  const lease = testSlots ? await testSlots.acquire(testWeight(file)) : null
  let warm
  try {
    ;({ warm } = await openWarmPool().run({
      file: resolve(testFileAbs(file)), extraEnv, limits, affinity: unit.affinity, gate,
    }))
  } finally {
    lease?.release()
  }
  let v = warmMod.warmVerdict(warm)
  // The warm run's failing cases, for a flake row's cause: a lost runner process or a file error names no case.
  const handOffWarm = r => {
    Object.assign(r, { mode: 'warm', overlapped: slot.overlapped, host: childHostOf(lease) })
    noteAffectedFailure(r)
    return { results: [r], requeue: [] }
  }
  const warmTimedOut = warm.kind === 'worker_lost' && warm.reason === 'timeout'
  let failures = [{ failureType: warmTimedOut ? 'timeout' : 'processError' }]
  if (warmTimedOut && handedOff({ unlistedFailures: failures })) {
    const stuck = { limitMs: FILE_STUCK_MS, text: `file limit of its warm run: ${warm.detail}` }
    return handOffWarm(evaluateFileExecution(file, {
      parsed: parseTapOutput('', repoRoot), tapText: '', err: null, ms: warm.wallMs, cpuMs: null, timedOut: true, stuck, stderrSnippet: '',
    }))
  }
  if (v.kind === 'attributed') {
    const r = judgeWarm(file, v)
    if (warmPasses(r)) {
      r.mode = 'warm'
      r.load1 = loadavg()[0]
      r.overlapped = slot.overlapped
      return { results: [r], requeue: [] }
    }
    if (!r.ok && handedOff(r)) return handOffWarm(r)
    v = { kind: 'warm_failed', why: r.reason || 'missing quarantined case' }
    failures = r.unlistedFailures
  }
  const retry = { kind: 'isolated', reason: 'warm-retry', files: [file], expectedMs: unit.expectedMs, affected: unit.affected }
  if (v.kind === 'isolation_required') {
    warmPool.telemetry['fast_tests.isolation_required'] += 1
    warmLearned.push({ file, why: `isolation required: ${[...new Set(v.violations.map(x => x.operation))].join(',')}` })
    console.error(warmMod.formatIsolationRequired(file, v.violations))
    return { results: [], requeue: [retry] }
  }
  return { results: [], requeue: [{ ...retry, warmFallbackOf: { file, why: v.why, failures } }] }
}
async function runPoolUnit(unit, slot) {
  if (unit.kind === 'warm') return runWarmUnit(unit, slot)
  // A re-queued warm file (trap hit or warm failure) re-runs isolated: never a first attempt.
  const r = await runOne(unit.files[0], unit.reason === 'warm-retry' ? 'warm_fallback_rerun' : 'first')
  if (r.mode !== 'unit-cache-hit') r.mode = unit.warmFallbackOf ? 'warm-fallback' : 'isolated'
  r.overlapped = slot.overlapped
  if (unit.warmFallbackOf) r.warmFailures = unit.warmFallbackOf.failures
  if (unit.warmFallbackOf && r.ok) {
    warmPool.telemetry['fast_tests.warm_fallbacks'] += 1
    warmLearned.push({ file: r.file, why: `warm fallback: ${unit.warmFallbackOf.why.replace(/\s+/g, ' ').slice(0, 160)}` })
    console.error(warmMod.formatWarmFallback(r.file, unit.warmFallbackOf.why))
  }
  noteAffectedFailure(r)
  return { results: [r], requeue: [] }
}
const hostLoad = () => ({
  host: hostname(), node: contendedMod.poolNodeOf(process.env), loadavg1m: loadavg()[0], cores: availableParallelism(),
  slotWaitMs: testSlots ? testSlots.stats().maxWaitMs : 0, loadShare: contendedMod.contendedLoadShare(process.env),
})
// A file that timed out on an overloaded shard of a split gate gets no second run here: another node's run decides it.
const handedOff = r => contendedMod !== null && contendedMod.overloadedHandOff(r, hostLoad(), process.env)
const flakeRetryEnabled = flakeMod ? !flakeMod.flakeRetryDisabled({ env: process.env }) : false
// Contended-timeout retry over the failures the overlap retry left (see lib/contended-timeout-retry.mts). Every
// considered result is remembered (one retry per file, ever); cleared files are swapped in after the pool drains.
// The failing cases of every re-run that did not pass, by file (a re-run that threw has none): GATE_FILE_FAIL_CAUSE reads them.
const failedReruns = []
const rerunAs = attempt => async file => {
  const failed = { file, failures: undefined }
  failedReruns.push(failed)
  const r = await runOne(file, attempt)
  if (r.ok) failedReruns.splice(failedReruns.indexOf(failed), 1)
  else failed.failures = r.unlistedFailures
  return r
}
const contendedSeen = new Set()
const contendedCleared = []
async function retryContendedTimeouts(failed) {
  if (!contendedMod) return failed.length === 0
  failed.forEach(r => contendedSeen.add(r))
  const out = await contendedMod.retryContendedTimeouts(failed, {
    enabled: flakeRetryEnabled,
    isolated: new Set(failed.filter(r => r.isolatedRetry === 'failed')),
    load: hostLoad(),
    rerun: rerunAs('contended_timeout_retry'),
    nowMs: () => Date.now(),
    nowIso: () => new Date().toISOString(),
    ledger: contendedMod.flakeLedgerSink(process.env),
    write: line => console.error(line),
  })
  if (out.kind === 'cleared') contendedCleared.push(...out.cleared)
  return out.ok
}
// The report's row of a result. limitMs (stuck limit; UI: wall cap), loadPerCore (host load at the file's end): read by
// lib/pre-enqueue-slow-tests.mts. cpuLimitMs (null: a browser suite), killed (null: not stopped at a limit, or a case
// failed before; its cpuMs is the CPU time the stop saw, or null): read by lib/pre-enqueue-test-cpu.mts.
const fileRowOf = r => ({
  file: r.file, ms: r.ms, cpuMs: r.cpuMs ?? null, tests: r.tests, pass: r.pass, skipped: r.skipped, todo: r.todo ?? 0, ok: r.ok,
  skippedNames: r.skippedNames ?? null,
  mode: r.mode || 'isolated',
  limitMs: isUiTierFile(r.file) ? FILE_WALL_MS : FILE_STUCK_MS,
  cpuLimitMs: isUiTierFile(r.file) ? null : FILE_LIMIT_MS,
  killed: r.killed ?? null,
  loadPerCore: (r.host?.load1 ?? r.load1 ?? NaN) / availableParallelism(),
})
const writeMarker = jsonOut ? line => writeFdAllSync(2, `${line}\n`) : line => console.log(line)
const batchReceipts = process.env.FAST_TEST_BATCH_RECEIPTS === '1'
  ? (await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-batch-receipts.mts')).href)).createBatchReceipts({
      token: filesStreamToken,
      head: onlyFilesRaw,
      rowOf: fileRowOf,
      drift: () => diffBenchResultsState(benchResultsBefore, snapshotBenchResultsState()),
      write: writeMarker,
    })
  : null
// Streamed (fail-fast) flake retries, merged into the end-of-run retry report below.
const streamRetries = []
async function admitStreamedFiles(files) {
  batchReceipts?.deliver(files)
  const missing = files.filter(f => !existsSync(testFileAbs(f)))
  if (missing.length > 0) throw new Error(`streamed batch names missing test file(s): ${missing.join(', ')}`)
  const admitted = files.filter(f => !excludedMap.has(f) && !selectedRunFiles.includes(f))
  skippedSelectedExcluded.push(...files.filter(f => excludedMap.has(f)))
  selectedRunFiles.push(...admitted)
  if (admitted.length > 0) fileManifest.plan(admitted)
  admitted.forEach(classifyFile)
  await buildFor(admitted)
  return planUnits(admitted)
}
const poolSource = filesStreamToken
  ? await poolMod.openGateBatchSource({
      token: filesStreamToken,
      head: plannedUnits,
      headFiles: onlyFilesRaw.length,
      plan: admitStreamedFiles,
      root: repoRoot,
      env: process.env,
      write: writeMarker,
      waitMs: null,
      hostSlots: () => {
        if (!testSlots) return null
        const { capacity, minCapacity, rank } = testSlots.stats()
        return { capacity, minCapacity, rank }
      },
    })
  : poolMod.staticUnitSource(plannedUnits)
let poolOutcome
let poolError = null
try {
  poolOutcome = await poolMod.runUnitPool({
    jobs: poolSchedule,
    limited: { test: isUiUnit, max: uiJobs },
    source: poolSource,
    run: async (unit, slot) => {
      const out = await runPoolUnit(unit, slot)
      for (const r of out.results) {
        fileManifest.settle(r.file, fileManifestMod.gateFileVerdictOf(r))
        batchReceipts?.settle(r)
      }
      return out
    },
    onFailure: filesStreamToken
      ? { kind: 'settle', after: jsonOut ? 'delivered' : 'in-flight', settle: async failed => {
          const retry = flakeMod
            ? await flakeMod.runIsolatedFlakeRetries(failed, {
                concurrency: effectiveJobs, enabled: flakeRetryEnabled, handedOff, rerun: rerunAs('overlap_flake_retry'),
              })
            : { concurrency: effectiveJobs, skipped: 'helper_missing', candidates: 0, flaky: [], failedAgain: [] }
          streamRetries.push({ failed, retry })
          if (retry.failedAgain.length === 0 && retry.flaky.length === failed.length) return true
          for (const f of retry.failedAgain) f.first.isolatedRetry = 'failed'
          return retryContendedTimeouts(failed.filter(r => !retry.flaky.some(f => f.first === r)))
        } }
      : { kind: 'run-all' },
  })
} catch (err) {
  poolError = { err }
} finally {
  await warmPool?.close()
  testSlots?.releaseParked() // the pool drained: parked host slots go back to the host for other runners
}
if (poolError) failRun(poolError.err)
const results = poolOutcome.results
if (warmPool) console.error(`fast-test warm pool: ${JSON.stringify(warmPool.telemetry)}`)

// Contention-flake isolated retry: the pool has drained, so each candidate re-runs with zero
// concurrent neighbours. Pass -> FLAKY_PASS (+ flake-ledger row); fail again -> hard FAIL.
// The helper is optional (like the scheduling helper): a checkout without scripts/run-fast-tests.mjs
// never retries, so every failure stays a hard FAIL and a visible WARN names the missing helper.
const streamRetried = new Set(streamRetries.flatMap(s => s.failed))
const finalRetry = flakeMod
  ? await flakeMod.runIsolatedFlakeRetries(results.filter(r => !streamRetried.has(r)), {
      concurrency: effectiveJobs,
      enabled: flakeRetryEnabled,
      handedOff,
      rerun: rerunAs('overlap_flake_retry'),
    })
  : {
      concurrency: effectiveJobs,
      skipped: results.some(r => r.ok === false) ? 'helper_missing' : null,
      candidates: 0,
      flaky: [],
      failedAgain: [],
    }
const flakeRetry = streamRetries.reduce(
  (acc, { retry }) => ({
    ...acc,
    skipped: acc.skipped ?? retry.skipped,
    candidates: acc.candidates + retry.candidates,
    flaky: [...retry.flaky, ...acc.flaky],
    failedAgain: [...retry.failedAgain, ...acc.failedAgain],
  }),
  finalRetry,
)
for (const f of flakeRetry.flaky) {
  results[results.indexOf(f.first)] = { ...f.retry, mode: 'isolated-retry', flakyPass: true, firstRunReason: f.reason }
}
for (const f of flakeRetry.failedAgain) f.first.isolatedRetry = 'failed'
if (!poolOutcome.stopped) await retryContendedTimeouts(results.filter(r => !r.ok && !contendedSeen.has(r)))
for (const c of contendedCleared) {
  results[results.indexOf(c.first)] = { ...c.retry, mode: 'contended-retry', contentionFlake: true, firstRunReason: c.first.reason }
}
const flakeLedger = flakeRetry.flaky.length > 0
  ? flakeMod.appendFlakeLedger(
      flakeMod.flakeLedgerEntries(flakeRetry.flaky, { sha: flakeMod.resolveHeadSha({ root: repoRoot }) }),
      { sink: flakeMod.flakeLedgerSink(process.env) },
    )
  : null
const flakeRetryLines = flakeMod
  ? flakeMod.formatFlakeRetrySummary(flakeRetry, flakeLedger)
  : flakeRetry.skipped === 'helper_missing'
    ? [`WARN: flake retry unavailable (${relative(repoRoot, FLAKE_HELPER_PATH)} missing); failures stay hard FAIL`]
    : []
const slotLine = testSlots ? flakeMod.formatTestSlotStats(testSlots.stats()) : null
if (slotLine) flakeRetryLines.push(slotLine)
// --json keeps stdout machine-readable; the FLAKY_PASS lines still reach the CI log on stderr.
if (jsonOut && flakeRetryLines.length > 0) console.error(flakeRetryLines.join('\n'))

// Files that failed warm (or tripped the isolation trap) but passed alone = hidden cross-file state interference.
// Remember them host-side (scheduling only, never pass/fail) so later runs isolate them up front.
const warmInterference = warmLearned.map(w => ({ file: w.file, why: w.why }))
if (warmInterference.length > 0 && learnedIsolatePath) {
  try {
    const learned = readLearnedIsolateFile(learnedIsolatePath)
    for (const { file } of warmInterference) learned.set(file, todayStr)
    mkdirSync(dirname(learnedIsolatePath), { recursive: true })
    const tmpPath = `${learnedIsolatePath}.tmp.${process.pid}`
    writeFileSync(tmpPath, `${JSON.stringify({ version: 1, files: Object.fromEntries([...learned].sort()) }, null, 1)}\n`)
    renameSync(tmpPath, learnedIsolatePath)
  } catch {
    // Learned isolation only affects scheduling.
  }
}

// 2nd verification pass on files where any quarantined case passed on run 1,
// guarding against nondeterminism before declaring a stale quarantine entry.
const staleEntries = []
const flakyQuarantined = []

const filesWithNowPassing = results.filter(r => r.nowPassingQuarantined.length > 0)
if (filesWithNowPassing.length > 0) {
  let sIdx = 0
  const verifyJobs = Math.min(jobs, filesWithNowPassing.length)
  async function verifyWorker() {
    while (sIdx < filesWithNowPassing.length) {
      const firstRun = filesWithNowPassing[sIdx++]
      const secondRun = await runOne(firstRun.file, 'quarantine_verify_rerun')
      for (const entry of firstRun.nowPassingQuarantined) {
        if (secondRun.passingSet.has(entry.testName)) {
          staleEntries.push({
            file: entry.file,
            testName: entry.testName,
            ownerStream: entry.ownerStream,
            kind: 'passed_2x',
            message: `stale quarantine entry — remove: ${entry.file} :: ${entry.testName} (passed 2/2 consecutive runs; owner=${entry.ownerStream})`,
          })
        } else {
          flakyQuarantined.push({
            file: entry.file,
            testName: entry.testName,
            ownerStream: entry.ownerStream,
          })
        }
      }
      // If an unlisted failure surfaced on the 2nd verification pass, keep it visible too.
      if (!secondRun.ok && firstRun.ok) {
        const slot = results.findIndex(r => r.file === firstRun.file)
        if (slot >= 0) results[slot] = secondRun
      }
    }
  }
  await Promise.all(Array.from({ length: verifyJobs }, verifyWorker))
}
// Final per-file verdicts after flake / contended retries and the verification pass (only changed verdicts re-write).
for (const r of results) fileManifest.settle(r.file, fileManifestMod.gateFileVerdictOf(r))
// After every retry / re-run: the shadow summary counts them (logged, never recorded).
if (gateUnits) console.error(gateUnits.summary())

for (const r of results) {
  for (const entry of r.missingQuarantined) {
    staleEntries.push({
      file: entry.file,
      testName: entry.testName,
      ownerStream: entry.ownerStream,
      kind: 'missing_case',
      message: `stale quarantine entry — remove: ${entry.file} :: ${entry.testName} (test case not found in suite; owner=${entry.ownerStream})`,
    })
  }
}

// No SILENT flake-retry: the former "re-verify up to 3 failures in isolation and report green" pass
// (deleted in Test-Suite v2 Phase 1a) hid flakes. The contention-flake retry above is visible: every
// isolated-retry pass is printed as FLAKY_PASS, carried in --json `flakeRetry`, and appended to the
// flake ledger so hygiene-and-retro can eliminate it; serial-run and mass failures are never retried.

// Fold paired CPU and wall samples into the live EMA overlay (deleted tests pruned). Serialize merges so
// concurrent shards keep each other's history.
if (!timingsDisabled && isDefaultTestsDir && results.length > 0) {
  let lock
  try {
    if (flakeMod) lock = await flakeMod.createTestSlotPool({ dir: `${timingsPath}.lock`, slots: 1 }).acquire()
    const samples = results
      .filter(r => r.ok && !r.timedOut)
      .map(r => ({ file: r.file, ms: r.ms, cpuMs: Number.isFinite(r.cpuMs) ? r.cpuMs : null }))
    const merged = liveTimingsMod.mergeLiveTimings(
      liveTimingsMod.readLiveTimings(timingsPath),
      samples,
      f => existsSync(join(repoRoot, f)),
    )
    liveTimingsMod.writeLiveTimingsAtomic(timingsPath, merged)
  } catch (err) {
    console.error(`WARN: test timing history ${timingsPath}: ${err.message}`)
  } finally {
    lock?.release()
  }
}

// --update-timings-seed: rewrite the checked-in seed from this full run (100ms granularity keeps
// diffs small). Only complete, unsharded, unscoped runs may replace it. Entries for files outside
// this run's tier (e.g. tests/ui after a backend run) are kept while the file exists, so the backend
// and --ui-only refreshes compose; entries for deleted files are dropped.
if (process.env.FAST_TEST_UPDATE_TIMINGS_SEED === '1') {
  if (!isDefaultTestsDir || shardActive || onlyFilesActive) {
    console.error('WARN: --update-timings-seed ignored (requires a full, unsharded, unscoped run of tests/)')
  } else {
    // One authoritative seed writer (scripts/lib/fast-test-timings-refresh.mts): merge + prune + atomic write.
    const seedMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/fast-test-timings-refresh.mts')).href)
    const merged = seedMod.mergeTimingsSeed(
      seedMod.readTimingsSeed(TIMINGS_SEED_PATH),
      new Map(results.map(r => [r.file, r.ms])),
      f => existsSync(join(repoRoot, f)),
    )
    seedMod.writeTimingsSeedAtomic(TIMINGS_SEED_PATH, merged.files)
    console.error(`Updated ${relative(repoRoot, TIMINGS_SEED_PATH)} (${merged.measured} measured, ${merged.kept} kept, ${merged.pruned} pruned)`)
  }
}

results.sort((a, b) => a.file.localeCompare(b.file))
staleEntries.sort((a, b) => `${a.file}\0${a.testName}`.localeCompare(`${b.file}\0${b.testName}`))

const benchResultsAfter = snapshotBenchResultsState()
const ledgerDrift = diffBenchResultsState(benchResultsBefore, benchResultsAfter)

const wallSec = Number(((Date.now() - tStart) / 1000).toFixed(1))
const passedFiles = results.filter(r => r.ok)
const failedFiles = results.filter(r => !r.ok)
const totalTests = results.reduce((n, r) => n + r.tests, 0)
const totalPass = results.reduce((n, r) => n + r.pass, 0)
const totalUnlistedFail = results.reduce((n, r) => n + r.fail, 0)
const totalQuarantinedFail = results.reduce((n, r) => n + r.quarantinedFail, 0)
const totalSkip = results.reduce((n, r) => n + r.skipped, 0)
const overallOk = failedFiles.length === 0 && staleEntries.length === 0 && ledgerDrift.length === 0
// The environment this verdict ran in (ci-auto-heal's CI_ONLY rung compares CI's attestation with a local re-run's).
// A checkout without the attestation module attests `unknown` (never matches CI) instead of failing the suite run.
const toolchainMod = await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/gate-toolchain-attestation.mts')).href)
  .catch(err => ({
    attestRunnerToolchain: () => ({ kind: 'unknown', reason: `attestation unavailable: ${err?.code ?? err}` }),
    formatToolchainAttestation: a => `Fast-test toolchain: unknown (${a.reason})`,
  }))
const toolchain = toolchainMod.attestRunnerToolchain(repoRoot)

const fileRows = results.map(fileRowOf)
const slowPassLines = fileRows.some(r => r.ok && r.ms > r.limitMs)
  ? (await import(pathToFileURL(resolve(repoRoot, 'scripts/lib/pre-enqueue-slow-tests.mts')).href)).slowPassLines(fileRows)
  : []
if (jsonOut) {
  if (slowPassLines.length > 0) console.error(slowPassLines.join('\n'))
  writeStdoutSync(JSON.stringify({
    ok: overallOk,
    toolchain,
    scoped: onlyFilesActive,
    ...(onlyFilesActive
      ? {
          selectedFiles: selectedRunFiles,
          skippedExcludedSelected: skippedSelectedExcluded,
        }
      : {}),
    wallSec,
    discovered: allDiscovered.length,
    fast: results.length,
    uiMode,
    ui: results.filter(r => isUiTierFile(r.file)).length,
    passedFiles: passedFiles.length,
    failedFiles: failedFiles.map(r => ({
      file: r.file,
      fail: r.fail,
      quarantinedFail: r.quarantinedFail,
      tests: r.tests,
      ms: r.ms,
      reason: r.reason,
      unlistedFailures: r.unlistedFailures.map(f => ({ name: f.name, location: f.location, error: f.error })),
    })),
    staleEntries,
    ledgerDrift,
    flakyQuarantined,
    flakeRetry: {
      enabled: flakeRetryEnabled,
      concurrency: flakeRetry.concurrency,
      skipped: flakeRetry.skipped,
      flakyPass: flakeRetry.flaky.map(f => ({ file: f.file, reason: f.reason })),
      failedAgain: flakeRetry.failedAgain.map(f => f.file),
      ledger: flakeLedger,
    },
    excluded: skippedByExclude.length,
    quarantined: totalQuarantinedCases,
    quarantinedCases: totalQuarantinedCases,
    quarantinedFiles: quarantinedFileCount,
    kernelQuarantinedCases,
    maxQuarantined: maxQuarantinedCases,
    maxQuarantinedCases,
    totalTests,
    totalPass,
    totalFail: totalUnlistedFail,
    totalQuarantinedFail,
    totalSkip,
    scheduling: {
      plannedWarmFiles: warmFileCount,
      warmFiles: results.filter(r => r.mode === 'warm').length,
      isolatedFiles: results.filter(r => r.mode !== 'warm' && r.mode !== 'unit-cache-hit').length,
      unitCacheHits: results.filter(r => r.mode === 'unit-cache-hit').length,
      warmPool: warmPool ? warmPool.telemetry : null,
      interference: warmInterference,
      testSlots: testSlots ? testSlots.stats() : null,
      affectedFirst: affectedFiles,
    },
    files: fileRows,
  }, null, 2))
} else {
  console.log(`\n${toolchainMod.formatToolchainAttestation(toolchain)}`)
  console.log(
    `Fast-test summary (${wallSec}s): ${passedFiles.length}/${results.length} files passed, ${failedFiles.length} failed` +
      ` (${totalPass}/${totalTests} cases passed, ${totalUnlistedFail} unlisted fail, ${totalQuarantinedFail} quarantined fail, ${totalSkip} skipped${qBanner})`,
  )
  // Per-file wall times for merge-gate shard balancing (scripts/lib/gate-shard-balance.mts harvests this line).
  // A unit-cache-hit file ran nothing: it has no wall time to balance on.
  const timed = results.filter(r => !r.timedOut && r.mode !== 'unit-cache-hit')
  console.log(`GATE_FILE_MS ${JSON.stringify(Object.fromEntries(timed.map(r => [r.file, r.ms])))}`)
  // Must directly follow GATE_FILE_MS: fleet-cpu-profile.mts pairs the two lines into a CPU-to-wall ratio.
  const cpuTimed = timed.filter(r => typeof r.cpuMs === 'number')
  console.log(`GATE_FILE_CPU_MS ${JSON.stringify(Object.fromEntries(cpuTimed.map(r => [r.file, r.cpuMs])))}`)
  if (slowPassLines.length > 0) console.log(slowPassLines.join('\n'))
  if (warmFileCount > 0) {
    const ranWarm = results.filter(r => r.mode === 'warm').length
    console.log(`Warm pool: ${ranWarm} file(s) ran warm, ${results.length - ranWarm} ran isolated`)
  }
  const unitCacheHits = results.filter(r => r.mode === 'unit-cache-hit').length
  if (unitCacheHits > 0) console.log(`Gate unit cache: ${unitCacheHits} file(s) skipped on an enforced hit (GATE_UNIT outcome=hit)`)
  if (warmInterference.length > 0) {
    console.log(
      `Note: ${warmInterference.length} file(s) settled on the isolated path after a warm run ` +
        `(isolated on later runs): ${warmInterference.map(i => `${i.file} (${i.why})`).join(', ')}`,
    )
  }
  if (flakeRetryLines.length > 0) console.log(flakeRetryLines.join('\n'))
  if (flakyQuarantined.length > 0) {
    console.log(
      `Note: ${flakyQuarantined.length} quarantined case(s) passed run 1 but failed verification run 2 (kept quarantined): ` +
        flakyQuarantined.map(f => `${f.file} :: ${f.testName}`).join(', '),
    )
  }
  if (failedFiles.length > 0) {
    for (const r of contendedMod ? failedFiles : []) {
      const reruns = failedReruns.filter(f => f.file === r.file).map(f => f.failures)
      const runs = [r.unlistedFailures, ...(r.warmFailures ? [r.warmFailures] : []), ...reruns]
      console.log(contendedMod.formatFailCause(r.file, runs))
    }
    console.log('\nFailing test files (unlisted failures):')
    for (const r of failedFiles) {
      console.log(`  FAIL ${r.file} (${r.fail} unlisted / ${r.tests} cases, ${r.ms}ms) — ${r.reason}`)
      for (const f of r.unlistedFailures.slice(0, 5)) {
        console.log(`    - [unlisted] ${f.name}${f.location ? ` (${f.location})` : ''}`)
        const diag = formatFailureDiagnostic(f.error)
        if (diag) {
          for (const diagLine of diag.split('\n')) {
            console.log(`      ${diagLine}`)
          }
        }
      }
    }
  }
  if (staleEntries.length > 0) {
    console.log(`\nStale quarantine entries (${staleEntries.length} — remove from ${quarantinePath}):`)
    for (const s of staleEntries) {
      console.log(`  STALE ${s.message}`)
    }
  }
  if (ledgerDrift.length > 0) {
    console.error(`\nFAIL: benchmarks/results/ drift detected during fast-test run (${ledgerDrift.length} change(s)):`)
    for (const item of ledgerDrift) {
      console.error(`  - ${item}`)
    }
  }
}

if (!overallOk) {
  process.exitCode = 1
}
EOF
suite_rc=$?

if [[ $gate_fail -ne 0 || $suite_rc -ne 0 ]]; then
  if (( JSON_OUT == 0 )); then
    echo
    echo "run-fast-tests: FAIL"
  fi
  exit 1
fi

if (( JSON_OUT == 0 )); then
  echo
  echo "run-fast-tests: PASS"
fi
