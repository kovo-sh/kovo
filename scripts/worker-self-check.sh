#!/usr/bin/env bash
# Coding-worker self-check (~15s): the ONLY validation a coding session runs before committing.
#
#   bash scripts/worker-self-check.sh [--fix] [--base <ref>]
#
# Steps over the worker's diff (merge-base(<base>, HEAD)...HEAD + working tree + untracked):
#   1. oxfmt on changed canonical-tier files (`--fix` writes first, then the check always runs);
#   2. warm incremental `tsc --noEmit` (`.kovo/tsc.tsbuildinfo`);
#   3. the directly changed / nearest impacted fast tests (scripts/lib/preflight-test-select.ts within
#      KOVO_SELF_CHECK_TEST_BUDGET_MS, default 15000; deferred suites are printed, never silently dropped);
#   4. kernel purity + manifest freshness, only when the diff touches a scripts/kernel-manifest.json file;
#   5. per-commit `Parity-case:` trailers (scripts/self-check-kernel-parity.sh -> the merge gate's own
#      scripts/check-contract-change.ts), only when the diff touches src/server/kernel/** or a manifest file;
#   6. the brief's `## Deliverable Check` manifest (scripts/check-cutover-manifest.mts) when $KOVO_WORKER_BRIEF names
#      the dispatched brief (kovo-dispatch worker-exec exports it; a cutover-shaped $KOVO_WORKER_STREAM requires one);
#   7. the pre-enqueue static ratchets (scripts/lib/pre-enqueue-static-ratchets.mts: worker-gate.sh's own registry,
#      diff-scoped by --base, minus its pre-enqueue skips), launched after oxfmt beside steps 2-5, reported last.
#
# It deliberately does NOT run the unsharded `worker-gate.sh --preflight`: the sharded pre-enqueue check runs the
# full repo guards + impacted suites right after the worker exits. Exit 0 = all steps green, 1 = a step failed,
# 2 = usage error. Fails closed when the diff or the test selection cannot be computed.
set -uo pipefail

FIX=0
BASE="${KOVO_GATE_BASE_REF:-main}"
while (($#)); do
  case "$1" in
    --fix) FIX=1 ;;
    --base)
      [[ $# -ge 2 ]] || { echo "worker-self-check: --base needs a ref" >&2; exit 2; }
      BASE="$2"; shift ;;
    -h|--help) sed -n '2,21p' "$0"; exit 0 ;;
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
MB="$(git merge-base "$BASE" HEAD 2>/dev/null)" || { echo "worker-self-check: no merge-base with $BASE" >&2; exit 1; }

mapfile -t CHANGED < <({
  git diff --name-only --diff-filter=d "$MB" HEAD
  git diff --name-only --diff-filter=d HEAD
  git ls-files --others --exclude-standard
} | sort -u)

fail=0
t0="$(date +%s)"
step() { printf '\n== self-check: %s\n' "$1"; }
run() { "$@" || { echo "worker-self-check: FAILED: $*"; fail=1; }; }

echo "worker-self-check: base $BASE ($MB), ${#CHANGED[@]} changed file(s)"

step "oxfmt (changed files)"
if ((FIX)); then run node scripts/check-oxfmt-changed.mjs --base "$BASE" --working --write; fi
run node scripts/check-oxfmt-changed.mjs --base "$BASE" --working

# Step 7 runs in the background over the formatted tree; its output is printed in its own section at the end.
RATCHET_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kovo-self-check-ratchets.XXXXXX")" \
  || { echo "worker-self-check: FAILED: mktemp for static ratchets" >&2; exit 1; }
node scripts/lib/pre-enqueue-static-ratchets.mts --root "$ROOT" --base "$BASE" >"$RATCHET_DIR/out.log" 2>&1 &
RATCHET_PID=$!
trap 'kill "$RATCHET_PID" 2>/dev/null; rm -rf "$RATCHET_DIR"' EXIT

step "incremental tsc"
mkdir -p .kovo
run node --max-old-space-size=8192 node_modules/typescript/bin/tsc --noEmit --incremental \
  --tsBuildInfoFile .kovo/tsc.tsbuildinfo

step "changed / impacted tests"
if ((${#CHANGED[@]} == 0)); then
  echo "no changed files"
else
  CSV="$(IFS=,; echo "${CHANGED[*]}")"
  if SEL="$(node scripts/lib/preflight-test-select.ts --changed "$CSV" \
    --budget-ms "${KOVO_SELF_CHECK_TEST_BUDGET_MS:-15000}")"; then
    mapfile -t TESTS < <(node -e '
      const s = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
      if (s.mode === "error") { console.error("selection error: " + s.reason); process.exit(1); }
      for (const d of s.deferredTests) console.error("deferred to pre-enqueue-check: " + d);
      for (const t of s.selectedTests) console.log(t);
    ' <<<"$SEL") || { echo "worker-self-check: FAILED: test selection"; fail=1; }
    if ((${#TESTS[@]} > 0)); then run node --test "${TESTS[@]}"; else echo "no impacted fast tests"; fi
  else
    echo "worker-self-check: FAILED: preflight-test-select"; fail=1
  fi
fi

step "kernel purity + manifest (kernel diffs only)"
KERNEL_HITS="$(printf '%s\n' "${CHANGED[@]}" | node -e '
  const fs = require("node:fs");
  const files = new Set(JSON.parse(fs.readFileSync("scripts/kernel-manifest.json", "utf8")).files);
  const hits = fs.readFileSync(0, "utf8").split("\n").filter(f => files.has(f));
  process.stdout.write(hits.join(" "));
')" || { echo "worker-self-check: FAILED: cannot read scripts/kernel-manifest.json"; fail=1; KERNEL_HITS=""; }
if [[ -n "$KERNEL_HITS" ]]; then
  echo "kernel files touched: $KERNEL_HITS"
  run node scripts/check-kernel-purity.ts --strict-verdict-core
  run node scripts/gen-kernel-manifest.ts --check
else
  echo "no kernel files touched"
fi

step "per-commit Parity-case trailers (kernel diffs only)"
run bash scripts/self-check-kernel-parity.sh --base "$BASE" < <(printf '%s\n' "${CHANGED[@]}")

step "deliverable check (dispatched brief manifest)"
if [[ -n "${KOVO_WORKER_BRIEF:-}" ]]; then
  run node scripts/check-cutover-manifest.mts --brief "$KOVO_WORKER_BRIEF" --repo "$ROOT" \
    --stream "${KOVO_WORKER_STREAM:-}"
else
  echo "no dispatched brief (\$KOVO_WORKER_BRIEF unset)"
fi

step "static ratchets (pre-enqueue registry)"
wait "$RATCHET_PID"; ratchet_rc=$?
cat "$RATCHET_DIR/out.log"
((ratchet_rc == 0)) || { echo "worker-self-check: FAILED: static ratchets (exit $ratchet_rc)"; fail=1; }

printf '\nworker-self-check: %s in %ss\n' "$( ((fail)) && echo FAILED || echo OK)" "$(( $(date +%s) - t0 ))"
exit "$fail"
