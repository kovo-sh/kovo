# shellcheck shell=bash
# kovo-paths.sh: fail-closed shell entry to scripts/lib/kovo-paths.mts (the one Kovo layout resolver). Source it, then
# `dir="$(kovo_path <key> [--node <name>] [--pool-config <file>] [--flag <dir>])" || exit`: never a guessed path.
KOVO_PATHS_MTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/kovo-paths.mts"
kovo_path() { local out; out="$(node "$KOVO_PATHS_MTS" get "$@")" && [[ -n "$out" ]] || { echo "kovo-paths: unresolved $*" >&2; return 1; }; printf '%s\n' "$out"; }
