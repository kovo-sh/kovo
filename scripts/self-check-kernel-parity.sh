#!/usr/bin/env bash
# Per-commit kernel parity-trailer step of scripts/worker-self-check.sh.
#
#   printf '%s\n' <changed paths...> | bash scripts/self-check-kernel-parity.sh --base <ref>
#
# When any changed path is under src/server/kernel/ or is a scripts/kernel-manifest.json member, runs the merge
# gate's own checker (scripts/check-contract-change.ts, which replays the parity gate on EVERY commit in
# merge-base(<ref>, HEAD)..HEAD) so a kernel commit without its `Parity-case:` trailer fails here, before enqueue.
# <ref> (worker-self-check.sh passes its $KOVO_GATE_BASE_REF-derived base) is resolved to a commit here and passed
# as that sha: an unresolvable ref fails closed instead of the checker's soft fallback to HEAD~1 / local main.
# Exit 0 = no kernel path or the checker passed; 1 = checker failed, the base does not resolve, or the manifest is
# unreadable (fail closed); 2 = usage error.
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

HITS="$(KOVO_ROOT="$ROOT" node -e '
  const fs = require("node:fs")
  const path = require("node:path")
  const manifest = path.join(process.env.KOVO_ROOT, "scripts/kernel-manifest.json")
  const files = new Set(JSON.parse(fs.readFileSync(manifest, "utf8")).files)
  const hits = fs.readFileSync(0, "utf8").split("\n").filter(f => f && (f.startsWith("src/server/kernel/") || files.has(f)))
  process.stdout.write(hits.join(" "))
')" || { echo "self-check-kernel-parity: FAILED: cannot read scripts/kernel-manifest.json (kernel membership unknown)" >&2; exit 1; }

if [[ -z "$HITS" ]]; then
  echo "no kernel files touched"
  exit 0
fi
echo "kernel files touched: $HITS"
BASE_SHA="$(git -C "$ROOT" rev-parse --verify --quiet "$BASE^{commit}")" \
  || { echo "self-check-kernel-parity: FAILED: base ref '$BASE' does not resolve to a commit" >&2; exit 1; }
echo "trailer lint base: $BASE ($BASE_SHA)"
exec node "$HERE/check-contract-change.ts" --root "$ROOT" --base "$BASE_SHA"
