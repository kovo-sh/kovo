#!/usr/bin/env bash
# dev-bootstrap: idempotent developer-workstation bootstrap for a Kovo checkout. Steps run in order from the repo
# root and stop at the first failure:
#   1. deps      `sandbox-dev npm ci --no-audit --no-fund` (else `npm ci --ignore-scripts --no-audit --no-fund`);
#                skipped when node_modules/.kovo-pool-join-lock.sha256 (the lockfile stamp pool-join.sh and
#                sync-remote-main.mjs also write) equals the sha256 of package-lock.json.
#   2. browser   `npx --no-install playwright install chromium-headless-shell` (the revision this checkout pins;
#                Playwright itself no-ops when it is already installed; never fetches an unpinned package).
#   3. image     `bash scripts/worker-source-hash.sh --tag kovo-worker:v4`; skipped when the image's
#                `kovo.worker.source_hash` label already equals `worker-source-hash.sh --print-hash`.
#   4. node      `node scripts/preflight-node-capabilities.ts` (shared-plane / scratch / browser / image preflight).
#   5. provider  `node scripts/preflight-provider-canary.mjs` (one tiny live turn per enabled model profile).
#
# Usage: bash scripts/dev-bootstrap.sh [--dry-run] [--no-docker] [--no-provider-canary]
#   --dry-run             print each pending step's command and run nothing (freshness probes are read-only).
#   --no-docker           skip the worker image and run the node preflight with --no-docker.
#   --no-provider-canary  skip step 5 (no model credentials on this workstation yet).
# Output: one `dev-bootstrap: <OK|SKIP|PLAN|FAILED> step=<name> ...` line per step on stdout (step output goes to
#         stderr), then `dev-bootstrap: DONE ...` or `dev-bootstrap: FAILED step=<name> ...`.
# Exit:   0 every step ok / skipped / planned, 1 a step failed (later steps not run), 2 usage.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DRY_RUN=0
DOCKER=1
PROVIDER_CANARY=1
WORKER_IMAGE="kovo-worker:v4"
NPM_STAMP="node_modules/.kovo-pool-join-lock.sha256"

usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
emit() { printf 'dev-bootstrap: %s\n' "$*"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --no-docker) DOCKER=0; shift ;;
    --no-provider-canary) PROVIDER_CANARY=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'dev-bootstrap: unknown argument: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done
cd "$ROOT"

ran=0
fail() { emit "FAILED step=$1 $2"; exit 1; }
# step <name> <cmd...>: PLAN under --dry-run, else run it (output -> stderr) and report OK / FAILED.
step() {
  local name="$1" rc=0 t0=$SECONDS
  shift
  if (( DRY_RUN == 1 )); then emit "PLAN step=${name} cmd=$*"; return 0; fi
  "$@" </dev/null >&2 || rc=$?
  (( rc == 0 )) || fail "$name" "rc=${rc}"
  ran=$((ran + 1))
  emit "OK step=${name} sec=$((SECONDS - t0))"
}
lock_sha() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# 1. deps
[[ -f package-lock.json ]] || fail deps "reason=package-lock-missing"
want_lock="$(lock_sha package-lock.json)"
if [[ -d node_modules && "$(cat "$NPM_STAMP" 2>/dev/null || true)" == "$want_lock" ]]; then
  emit "SKIP step=deps reason=lockfile-stamp-fresh"
else
  npm_ci=(npm ci --ignore-scripts --no-audit --no-fund)
  command -v sandbox-dev >/dev/null 2>&1 && npm_ci=(sandbox-dev npm ci --no-audit --no-fund)
  step deps "${npm_ci[@]}"
  if (( DRY_RUN == 0 )); then mkdir -p node_modules && printf '%s\n' "$want_lock" >"$NPM_STAMP"; fi
fi

# 2. browser
step browser npx --no-install playwright install chromium-headless-shell

# 3. image
if (( DOCKER == 0 )); then
  emit "SKIP step=image reason=--no-docker"
else
  command -v docker >/dev/null 2>&1 || fail image "reason=docker-missing (install Docker or pass --no-docker)"
  want_hash="$(bash scripts/worker-source-hash.sh --print-hash)" || fail image "reason=worker-source-hash-failed"
  have_hash="$(docker image inspect -f '{{ index .Config.Labels "kovo.worker.source_hash" }}' "$WORKER_IMAGE" \
    2>/dev/null || true)"
  if [[ -n "$want_hash" && "$have_hash" == "$want_hash" ]]; then
    emit "SKIP step=image reason=source-hash-fresh image=${WORKER_IMAGE} hash=${want_hash:0:12}"
  else
    step image bash scripts/worker-source-hash.sh --tag "$WORKER_IMAGE"
  fi
fi

# 4. node capability preflight
node_args=(node scripts/preflight-node-capabilities.ts)
(( DOCKER == 1 )) || node_args+=(--no-docker)
step node "${node_args[@]}"

# 5. provider canary
if (( PROVIDER_CANARY == 0 )); then
  emit "SKIP step=provider reason=--no-provider-canary"
else
  step provider node scripts/preflight-provider-canary.mjs
fi

emit "DONE ran=${ran} dry_run=${DRY_RUN}"
