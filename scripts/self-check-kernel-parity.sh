#!/usr/bin/env bash
# Per-commit contract-change / parity-trailer step of scripts/worker-self-check.sh.
#
#   bash scripts/self-check-kernel-parity.sh --base <ref>
#
# Always runs the merge gate's own checker (scripts/check-contract-change.ts, ~0.05s: one `git diff --name-status`
# decides the common case), which replays the parity gate on EVERY commit in merge-base(<ref>, HEAD)..HEAD. Kernel
# membership is the checker's alone (HEAD manifest, base manifest when it changed, deleted kernel files included):
# no shell pre-filter here may disagree with it, so a kernel commit without its `Parity-case:` / `Kernel-cosmetic:` /
# `Contract-change:` trailer fails here (with the checker's exact requirement) instead of 0.1s into merge-enqueue.
# <ref> (worker-self-check.sh passes its $KOVO_GATE_BASE_REF-derived base) is resolved to a commit here and passed
# as that sha: an unresolvable ref fails closed instead of the checker's soft fallback to HEAD~1 / local main.
# Exit 0 = the checker passed; 1 = checker failed or the base does not resolve (fail closed); 2 = usage error.
set -uo pipefail

BASE=""
while (($#)); do
  case "$1" in
    --base)
      [[ $# -ge 2 ]] || { echo "self-check-kernel-parity: --base needs a ref" >&2; exit 2; }
      BASE="$2"; shift ;;
    *) echo "self-check-kernel-parity: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done
[[ -n "$BASE" ]] || { echo "self-check-kernel-parity: --base is required" >&2; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "self-check-kernel-parity: not a git checkout" >&2; exit 1; }
BASE_SHA="$(git -C "$ROOT" rev-parse --verify --quiet "$BASE^{commit}")" \
  || { echo "self-check-kernel-parity: FAILED: base ref '$BASE' does not resolve to a commit" >&2; exit 1; }
echo "trailer lint base: $BASE ($BASE_SHA)"
exec node "$HERE/check-contract-change.ts" --root "$ROOT" --base "$BASE_SHA"
