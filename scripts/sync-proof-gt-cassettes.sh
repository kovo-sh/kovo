#!/usr/bin/env bash
# sync-proof-gt-cassettes: push the recorded Proof-GT cassette bundles to every LAN pool worker so
# `node scripts/proof-gt-replay.mts --cassettes "$KOVO_PROOF_GT_CASSETTES_DIR/latest.jsonl.gz"` runs there too.
#
# Usage: bash scripts/sync-proof-gt-cassettes.sh [<cassettes-file>...]
#   default: every latest / rep12-latest / micro*-* bundle in $HOME/.cache/kovo/proof-gt-cassettes
#
# The ONE implementation is scripts/lib/pool-cassette-sync.mts (also run by kovo-dispatch before Proof-GT jobs):
# hosts are every non-`local` pool registry node (KOVO_POOL_CONFIG names an explicit compute-pool.json); an
# unchanged bundle set (content sha256 of the published manifest and bundles, probed over ssh) skips the rsync.
#
# Output: one `SYNC_OK <host> manifest=<id>[ (unchanged)]` / `SYNC_FAIL <host> step=<probe|rsync|publish> exit=<n>` line per
# host, then `SYNC_SUMMARY ok=<n> fail=<n>`. Exit 0 all ok, 1 any host failed, 2 usage / missing file / registry.
# Env: KOVO_SSH_BIN (ssh binary; tests inject a shim), KOVO_RSYNC_BIN, KOVO_SSH_CONNECT_TIMEOUT (default 10).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  sed -n '2,14p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
  exit 0
fi
exec node "${REPO_ROOT}/scripts/lib/pool-cassette-sync.mts" "$@"
