#!/usr/bin/env bash
# Coding-worker self-check (~60-90s measured; run it with a 600000ms tool timeout or in the background): the ONLY
# validation a coding session runs before committing.
#
#   bash scripts/worker-self-check.sh [--fix] [--base <ref>]
#
# Steps over the worker's diff (merge-base(<base>, HEAD)...HEAD + working tree + untracked):
#   1. oxfmt on changed canonical-tier files (`--fix` writes first, then the check always runs);
#   1b. `--fix` only, and only when the diff adds a `side: "tp"` case under tests/parity/corpus/: refresh
#      scripts/tp-invariance-baseline.json (scripts/kernel-tp-invariance-fuzzer.mts --update-baseline, ~40s); a refused
#      update fails the step and leaves the baseline untouched;
#   2. warm incremental `tsc --noEmit` (`.kovo/tsc.tsbuildinfo`);
#   3. the directly changed / nearest impacted fast tests. scripts/lib/worker-self-check-select.mts, the pre-enqueue
#      check's own selector, is the only source of tests and gives each its class; worker-self-check-run.mts runs them,
#      $KOVO_FAST_TEST_JOBS at a time when set. Must-run tests (changed tests, pinned invariants, this branch's own
#      recorded gate failures, failures on 2+ other branches from the history the dispatcher sends) always run.
#      Budgeted ones stop being started once KOVO_SELF_CHECK_TEST_BUDGET_MS (default 15000) has really been spent;
#      those not run are listed as DEFERRED to the pre-enqueue check: no pass, no failure. A free tests-only machine may
#      prove budgeted ones meanwhile (they count as run). A selector error, or no affected test for a change that fast
#      tests reach, fails the step;
#   4. kernel purity + manifest freshness, only when the diff touches a scripts/kernel-manifest.json file;
#   5. per-commit `Parity-case:` / `Contract-change:` trailers (scripts/self-check-kernel-parity.sh -> the merge
#      gate's own scripts/check-contract-change.ts against the same resolved base; always run, ~0.05s: the checker
#      alone decides which commits need a trailer), then the gate's TP-twin rule over the same range
#      (scripts/check-kernel-review.ts --tp-twins-only, under 1s: a new rejecting FP case needs a confirming TP twin;
#      a missing review stamp never fails it);
#   5b. merge-enqueue hygiene guards (always run, launched beside step 2, reported in their own section): the
#      pre-enqueue STALE_REVERT guard over the commits (scripts/lib/stale-revert-guard.mts --target <base>, exit 75 =
#      INCONCLUSIVE) and the gate's zero-contention registries + generated-index ratchet
#      (scripts/check-zero-contention-registries.ts --base <fork point>), run directly so a memoized or inconclusive
#      step 7 never hides the 0.1s bounce they cause at enqueue;
#   6. the brief's `## Deliverable Check` manifest incl. argv-only exit_commands (scripts/check-cutover-manifest.mts
#      --allow-override: a valid .kovo/gate-override.json receipt passes) when $KOVO_WORKER_BRIEF names
#      the dispatched brief (kovo-dispatch worker-exec exports it; a cutover-shaped $KOVO_WORKER_STREAM requires one);
#   7. the pre-enqueue static ratchets (scripts/lib/pre-enqueue-static-ratchets.mts: worker-gate.sh's own registry,
#      diff-scoped by --base, minus its pre-enqueue skips) plus the gate's strict-scope phase over the worktree
#      (scripts/lib/gate-strict-scope.sh: check-strict-scope.ts + check-no-new-mjs.mts, untracked files included),
#      launched after oxfmt beside steps 2-5b, reported last;
#   8. worktree-root hygiene: fails naming every untracked, non-ignored file the run itself created at the worktree
#      root (a test shim treating argv words as file names in its cwd), compared against a snapshot taken at start.
#
# It deliberately does NOT run the unsharded `worker-gate.sh --preflight`: the sharded pre-enqueue check runs the
# full repo guards + impacted suites right after the worker exits. Exit 0 = no step failed (final line `OK`, or
# `INCONCLUSIVE` when the static ratchets exited 75 = no verdict: never a pass, deferred to the pre-enqueue check and
# merge gate, which stay authoritative), 1 = a step failed, 2 = usage error. Base: --base, else $KOVO_LANDING_BASE
# (the commit the branch will land on, set by the dispatcher for first sessions and repairs alike:
# scripts/lib/landing-base.mts), else $KOVO_GATE_BASE_REF, else main. Every step covers the whole branch since its fork
# point with that base. Fails closed when the base, the diff or the test selection cannot be computed.
#
# Cost line, second to last, on every run that got past its base check (one line, read by scripts/lib/worker-cost.mts;
# fields are only ever appended):
#   worker-self-check: COST wall_s=<int> cpu_s=<n.n> tests_run=<n> tests_deferred=<n> tests_chosen=<n> status=<status>
# status = OK, FAILED or INCONCLUSIVE.
# chosen = selected tests, run = those run here or proven on a tests-only machine, deferred = affected tests left to the
# pre-enqueue check, by the clock (chosen - run) or by the selector's estimate. The three read `unknown` when the
# selection failed. Wall and CPU cover the whole self-check with its child processes.
#
# Failure summary: every step's output streams live and is also captured; on failure the last lines are
# `worker-self-check: FAILED_STEPS=<step>; ...`, then `worker-self-check: FAILED_TEST_FILES=<n>` with one `   - <file>`
# line per failing impacted test file, plus the last 15 non-blank log lines of each failed command, so a
# worker fixes the named step without rerunning the whole check. Only exit codes decide failure (a `node --test`
# `todo` entry exits 0 and never counts); a cold `.kovo/tsc.tsbuildinfo` is a note (a full, slower typecheck), never
# a failure.
set -uo pipefail

FIX=0
BASE="${KOVO_LANDING_BASE:-${KOVO_GATE_BASE_REF:-main}}"
while (($#)); do
  case "$1" in
    --fix) FIX=1 ;;
    --base)
      [[ $# -ge 2 ]] || { echo "worker-self-check: --base needs a ref" >&2; exit 2; }
      BASE="$2"; shift ;;
    -h|--help) sed -n '2,63p' "$0"; exit 0 ;;
    *) echo "worker-self-check: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "worker-self-check: not a git checkout" >&2; exit 1; }
cd "$ROOT" || exit 1
# Every node step (tsc, test selection, `node --test`) runs under the mise.toml-pinned node, never a distro node whose
# node:test harness can hang on pending promises (the ONE gate-runner selection; see scripts/run-fast-tests.sh).
# shellcheck source=lib/prefer-mise-node.sh
# Fail closed: without the selector every later step would silently run on the inherited (possibly distro) node.
. scripts/lib/prefer-mise-node.sh || { echo "worker-self-check: cannot source scripts/lib/prefer-mise-node.sh" >&2; exit 1; }
prefer_mise_node || { echo "worker-self-check: prefer_mise_node failed" >&2; exit 1; }
git rev-parse --verify --quiet "$BASE^{commit}" >/dev/null || {
  echo "worker-self-check: FAILED: base '$BASE' (the commit this branch lands on) does not resolve in this checkout;" \
    "nothing was checked. Fetch that commit or pass --base <ref>; the session's start commit is no substitute" >&2
  exit 1
}
# The fork point is taken now, not at dispatch: a main merged during the session is not the branch's own diff.
MB="$(git merge-base "$BASE" HEAD 2>/dev/null)" || { echo "worker-self-check: FAILED: no merge-base with $BASE" >&2; exit 1; }
LANDS_ON="$BASE" # the stale-revert guard compares with the real target
# A main merged into a branch that lands elsewhere is not that branch's diff either: the newer main, or one that diverged
# from the landing base, wins (the preflight gate's own rule: gateRangeBase in kovo-dispatch-target-ref.mts).
for up in origin/main main; do
  up_mb="$(git merge-base "$up" HEAD 2>/dev/null)" || continue
  git merge-base --is-ancestor "$up_mb" "$MB" || { MB="$up_mb"; BASE="$up_mb"; }
done

mapfile -t CHANGED < <({
  git diff --name-only --diff-filter=d "$MB" HEAD
  git diff --name-only --diff-filter=d HEAD
  git ls-files --others --exclude-standard
} | sort -u)

# What the test selection sees: deleted and renamed-away paths too, so a deletion still selects the tests naming them.
mapfile -t SELECT_CHANGED < <({
  git diff --name-only --no-renames "$MB" HEAD
  git diff --name-only --no-renames HEAD
  git ls-files --others --exclude-standard
} | sort -u)

# Untracked, non-ignored worktree-root files present before the run (NUL-safe), for the step-8 hygiene check.
declare -A ROOT_UNTRACKED_BEFORE=()
while IFS= read -r -d '' f; do [[ "$f" == */* ]] || ROOT_UNTRACKED_BEFORE["$f"]=1
done < <(git ls-files -z --others --exclude-standard)

fail=0
t0="$(date +%s)"
LOG_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-self-check.XXXXXX")" \
  || { echo "worker-self-check: FAILED: mktemp for step logs" >&2; exit 1; }
RATCHET_PID=""
declare -A BG_PID=()
trap 'for p in $RATCHET_PID "${BG_PID[@]}"; do kill "$p" 2>/dev/null; done; rm -rf "$LOG_DIR"' EXIT
STEP=""
RUN_N=0
FAILED_STEPS=()
FAILED_LOGS=()
FAILED_TEST_FILES=()
INCONCLUSIVE_STEPS=()
TESTS_CHOSEN=0 TESTS_RUN=0 TESTS_DEFERRED=0
step() { STEP="$1"; printf '\n== self-check: %s\n' "$1"; }
# failed_step [log]: mark the current step failed; its log (if any) is tailed in the final summary.
failed_step() { fail=1; FAILED_STEPS+=("$STEP"); FAILED_LOGS+=("${1:-}"); }
# run <cmd...>: stream the command's output (stdout + stderr) and keep a copy for the failure summary.
run() {
  RUN_N=$((RUN_N + 1))
  local log="$LOG_DIR/run-$RUN_N.log" rc
  "$@" 2>&1 | tee "$log"
  rc="${PIPESTATUS[0]}"
  ((rc == 0)) || { echo "worker-self-check: FAILED: $* (exit $rc)"; failed_step "$log"; }
}
# launch <name> <cmd...>: start the command in the background; `settle <name> <cmd...>` prints and judges it later.
launch() {
  local name="$1"; shift
  "$@" >"$LOG_DIR/bg-$name.log" 2>&1 &
  BG_PID["$name"]=$!
}
# settle <name> <cmd...>: wait for a launched command and print its output in the current section. Exit 75
# (INFRA_FAULT_EXIT: no verdict) is INCONCLUSIVE, never a pass or failure; any other nonzero exit fails the step.
settle() {
  local name="$1" log="$LOG_DIR/bg-$1.log" rc; shift
  wait "${BG_PID["$name"]}"; rc=$?
  unset "BG_PID[$name]"
  cat "$log"
  if ((rc == 75)); then
    echo "worker-self-check: INCONCLUSIVE: $* (deferred to merge gate)"; INCONCLUSIVE_STEPS+=("$STEP")
  elif ((rc != 0)); then
    echo "worker-self-check: FAILED: $* (exit $rc)"; failed_step "$log"
  fi
}
# The failed steps (deduplicated, in order) and the last 15 non-blank lines of each failed command's log.
failure_summary() {
  local i names="" seen=$'\n'
  for i in "${!FAILED_STEPS[@]}"; do
    [[ "$seen" == *$'\n'"${FAILED_STEPS[i]}"$'\n'* ]] && continue
    seen+="${FAILED_STEPS[i]}"$'\n'
    names+="${names:+; }${FAILED_STEPS[i]}"
  done
  printf '\nworker-self-check: FAILED_STEPS=%s\n' "$names"
  if ((${#FAILED_TEST_FILES[@]})); then
    printf 'worker-self-check: FAILED_TEST_FILES=%s\n' "${#FAILED_TEST_FILES[@]}"
    printf '   - %s\n' "${FAILED_TEST_FILES[@]}"
  fi
  for i in "${!FAILED_STEPS[@]}"; do
    [[ -n "${FAILED_LOGS[i]}" && -s "${FAILED_LOGS[i]}" ]] || continue
    printf -- '-- %s (last 15 log lines)\n' "${FAILED_STEPS[i]}"
    grep -v -E '^[[:space:]]*$' "${FAILED_LOGS[i]}" | tail -n 15 | sed 's/^/   | /'
  done
}

echo "worker-self-check: base $BASE ($MB), ${#CHANGED[@]} changed file(s)"

step "oxfmt (changed files)"
if ((FIX)); then run node scripts/check-oxfmt-changed.mjs --base "$BASE" --working --write; fi
run node scripts/check-oxfmt-changed.mjs --base "$BASE" --working

TP_BASELINE=scripts/tp-invariance-baseline.json
if ((FIX)); then
  # --no-renames: a renamed case has a new id, so its baseline cells are new too.
  mapfile -t ADDED_CORPUS < <({
    git diff --name-only --no-renames --diff-filter=A "$MB" -- 'tests/parity/corpus/*.json'
    git ls-files --others --exclude-standard -- 'tests/parity/corpus/*.json'
  } | sort -u)
  if ((${#ADDED_CORPUS[@]})); then
    step "TP-invariance baseline (new TP corpus cases)"
    if ! NEW_TP="$(node -e '
      const fs = require("node:fs");
      const isTp = f => JSON.parse(fs.readFileSync(f, "utf8")).side === "tp";
      process.stdout.write(process.argv.slice(1).filter(isTp).join(" "));
    ' "${ADDED_CORPUS[@]}")"; then
      echo "worker-self-check: FAILED: cannot read the added parity corpus cases"; failed_step
    elif [[ -n "$NEW_TP" ]]; then
      echo "new TP corpus case(s): $NEW_TP"
      run node scripts/kernel-tp-invariance-fuzzer.mts --update-baseline
      if ! git diff --quiet HEAD -- "$TP_BASELINE"; then
        echo "note: $TP_BASELINE is refreshed: commit it with the new case(s)"
        [[ " ${SELECT_CHANGED[*]} " == *" $TP_BASELINE "* ]] || SELECT_CHANGED+=("$TP_BASELINE")
      fi
    else
      echo "no new TP corpus case"
    fi
  fi
fi

# Step 7 runs in the background over the formatted tree; its output is printed in its own section at the end.
# The ratchets compare two trees, so they get the fork point: against a newer main its own changes would read as ours.
RATCHET_LOG="$LOG_DIR/static-ratchets.log"
node scripts/lib/pre-enqueue-static-ratchets.mts --root "$ROOT" --base "$MB" >"$RATCHET_LOG" 2>&1 &
RATCHET_PID=$!
# Step 5b too: both guards only read the commits and the formatted tree.
STALE_REVERT=(node scripts/lib/stale-revert-guard.mts --repo "$ROOT" --target "$LANDS_ON")
REGISTRIES=(node scripts/check-zero-contention-registries.ts --root "$ROOT" --base "$MB")
launch stale-revert "${STALE_REVERT[@]}"
launch registries "${REGISTRIES[@]}"

step "incremental tsc"
mkdir -p .kovo
[[ -s .kovo/tsc.tsbuildinfo ]] || echo "note: cold .kovo/tsc.tsbuildinfo: a full (slower) typecheck seeds it;" \
  "not a failure (\`bash scripts/wt-new.sh --seed-only .\` pre-seeds a worktree)"
run node --max-old-space-size=8192 node_modules/typescript/bin/tsc --noEmit --incremental \
  --tsBuildInfoFile .kovo/tsc.tsbuildinfo

step "changed / impacted tests"
if ((${#SELECT_CHANGED[@]} == 0)); then
  echo "no changed files"
else
  # A file, never an argument: Linux refuses a single argument over 128 KiB, which 3,000 paths are.
  CHANGED_LIST="$LOG_DIR/changed-files.txt"
  printf '%s\n' "${SELECT_CHANGED[@]}" >"$CHANGED_LIST"
  SELECTION="$LOG_DIR/selection.json"
  RESULT="$LOG_DIR/test-result.txt"
  TESTS_CHOSEN=unknown TESTS_RUN=unknown TESTS_DEFERRED=unknown
  if node scripts/lib/worker-self-check-select.mts --changed-from "$CHANGED_LIST" \
    --budget-ms "${KOVO_SELF_CHECK_TEST_BUDGET_MS:-15000}" >"$SELECTION"; then
    run node scripts/lib/worker-self-check-run.mts --selection "$SELECTION" --changed-from "$CHANGED_LIST" \
      --result "$RESULT"
    if [[ -s "$RESULT" ]]; then
      { read -r TESTS_CHOSEN TESTS_RUN TESTS_DEFERRED; mapfile -t FAILED_TEST_FILES; } <"$RESULT"
      ((${#FAILED_TEST_FILES[@]} == 0)) ||
        echo "worker-self-check: ${#FAILED_TEST_FILES[@]} failing impacted test file(s): ${FAILED_TEST_FILES[*]}"
    fi
  else
    echo "worker-self-check: FAILED: worker-self-check-select"; failed_step
  fi
fi

step "kernel purity + manifest (kernel diffs only)"
KERNEL_HITS="$(printf '%s\n' "${CHANGED[@]}" | node -e '
  const fs = require("node:fs");
  const files = new Set(JSON.parse(fs.readFileSync("scripts/kernel-manifest.json", "utf8")).files);
  const hits = fs.readFileSync(0, "utf8").split("\n").filter(f => files.has(f));
  process.stdout.write(hits.join(" "));
')" || { echo "worker-self-check: FAILED: cannot read scripts/kernel-manifest.json"; failed_step; KERNEL_HITS=""; }
if [[ -n "$KERNEL_HITS" ]]; then
  echo "kernel files touched: $KERNEL_HITS"
  run node scripts/check-kernel-purity.ts --strict-verdict-core
  run node scripts/gen-kernel-manifest.ts --check
else
  echo "no kernel files touched"
fi

step "per-commit Parity-case / Contract-change trailers + TP twins"
run bash scripts/self-check-kernel-parity.sh --base "$BASE"

step "merge-enqueue hygiene (stale-revert, zero-contention registries)"
settle stale-revert "${STALE_REVERT[@]}"
settle registries "${REGISTRIES[@]}"

step "deliverable check (dispatched brief manifest)"
if [[ -n "${KOVO_WORKER_BRIEF:-}" ]]; then
  # --allow-override: a valid uncommitted .kovo/gate-override.json (scripts/kovo-gate-override.mts) passes as
  # HANDOFF_OVERRIDE_RECORDED; the host job-done never honours it here (the job settles state=handoff_override).
  run node scripts/check-cutover-manifest.mts --brief "$KOVO_WORKER_BRIEF" --repo "$ROOT" \
    --stream "${KOVO_WORKER_STREAM:-}" --allow-override
else
  echo "no dispatched brief (\$KOVO_WORKER_BRIEF unset)"
fi

step "static ratchets (pre-enqueue registry)"
wait "$RATCHET_PID"; ratchet_rc=$?
RATCHET_PID=""
cat "$RATCHET_LOG"
# 75 = INFRA_FAULT_EXIT (scripts/lib/merge-infra-verdict.mts): the ratchets produced no verdict on the branch.
if ((ratchet_rc == 75)); then
  echo "worker-self-check: static ratchets INCONCLUSIVE (deferred to merge gate): not a pass, not a branch failure"
  INCONCLUSIVE_STEPS+=("$STEP")
elif ((ratchet_rc != 0)); then
  echo "worker-self-check: FAILED: static ratchets (exit $ratchet_rc)"; failed_step "$RATCHET_LOG"
fi

step "worktree-root hygiene (no files created by the run)"
CREATED_AT_ROOT=()
while IFS= read -r -d '' f; do
  [[ "$f" == */* || -n "${ROOT_UNTRACKED_BEFORE["$f"]+x}" ]] || CREATED_AT_ROOT+=("$f")
done < <(git ls-files -z --others --exclude-standard)
if ((${#CREATED_AT_ROOT[@]})); then
  echo "worker-self-check: FAILED: the run created ${#CREATED_AT_ROOT[@]} untracked file(s) at the worktree root" \
    "(a test or shim wrote into its cwd; write under a temp dir instead):"
  printf '   - %q\n' "${CREATED_AT_ROOT[@]}"
  failed_step
else
  echo "no new untracked files at the worktree root"
fi

((fail == 0)) || failure_summary
if ((fail)); then status=FAILED
elif ((${#INCONCLUSIVE_STEPS[@]})); then status=INCONCLUSIVE
  printf '\nworker-self-check: INCONCLUSIVE_STEPS=%s (deferred to merge gate; commit and hand off)\n' \
    "$(IFS=';'; echo "${INCONCLUSIVE_STEPS[*]}")"
else status=OK
fi
WALL_S="$(($(date +%s) - t0))"
# `times` runs in this shell, not in $(...): a subshell starts with zeroed child times. Line 2 is the children.
LC_ALL=C times >"$LOG_DIR/times.txt"
CPU_S="$(LC_ALL=C awk -F'[ms ]+' '{ s += $1 * 60 + $2 + $3 * 60 + $4 } END { printf "%.1f", s }' "$LOG_DIR/times.txt")"
printf '\nworker-self-check: COST wall_s=%s cpu_s=%s tests_run=%s tests_deferred=%s tests_chosen=%s status=%s\n' \
  "$WALL_S" "$CPU_S" "$TESTS_RUN" "$TESTS_DEFERRED" "$TESTS_CHOSEN" "$status"
printf 'worker-self-check: %s in %ss\n' "$status" "$WALL_S"
exit "$fail"
