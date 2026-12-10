# shellcheck shell=bash
# Tree-keyed incremental-tsc seeds for scripts/worker-gate.sh (sourced; needs TSC_CACHE_DIR, TSC_LOCAL_BUILDINFO,
# tsc_seed_buildinfo, tsc_publish_buildinfo).
#
# Every green gate on a pool node publishes its buildinfo under the TREE it typechecked
# (`$TSC_CACHE_DIR/gate-tsc-trees/<tree>.tsbuildinfo` + `.origin.json` sidecar via scripts/lib/tsc-seed.mts). A merge
# gate's base is usually the tip an earlier gate on this node just passed, so seeding from `<base tree>` leaves tsc
# only the batch diff to recheck. A miss (no seed for this base tree, or the installer rejects it) falls through to
# the host gate cache / main seed chain and finally a cold FULL `tsc`: the typecheck always runs, it is never
# skipped. TypeScript re-validates every file hash, so a seed is only ever less warm, never wrong.
#
# Interface: tsc_tree_seed_install, tsc_tree_seed_publish.

TSC_TREE_SEED_DIR="${TSC_CACHE_DIR:-${HOME}/.cache/kovo}/gate-tsc-trees"
# Disk bound only (each seed is a full-program buildinfo): the newest seeds are kept, older ones pruned.
# kovo-cap: physical:GATE_TSC_TREE_SEEDS_PER_NODE
TSC_TREE_SEED_KEEP=6

tsc_tree_seed_path() {
  local tree
  tree="$(git rev-parse --verify --quiet "${1}^{tree}" 2>/dev/null)" || return 1
  [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || return 1
  printf '%s/%s.tsbuildinfo\n' "$TSC_TREE_SEED_DIR" "$tree"
}

# Seed the local buildinfo from the base tree's seed. Returns 1 on a miss (caller continues its seed chain).
tsc_tree_seed_install() {
  local base="${KOVO_GATE_BASE_REF:-}" seed
  [[ -n "$base" ]] || return 1
  seed="$(tsc_tree_seed_path "$base")" || return 1
  if [[ ! -f "$seed" ]]; then
    echo "typecheck: no tree seed for base ${base:0:12} (cache miss; continuing the seed chain)"
    return 1
  fi
  tsc_seed_buildinfo "$seed" || { echo "typecheck: tree seed rejected; continuing the seed chain" >&2; return 1; }
  echo "typecheck: seeded from base tree $(basename "$seed" .tsbuildinfo | cut -c1-12)"
}

# Publish the green local buildinfo under HEAD's tree and prune the oldest seeds beyond the keep bound.
tsc_tree_seed_publish() {
  local seed old
  seed="$(tsc_tree_seed_path HEAD)" || return 1
  mkdir -p "$TSC_TREE_SEED_DIR" || return 1
  tsc_publish_buildinfo "$seed" || return 1
  while IFS= read -r old; do
    rm -f -- "$old" "${old}.origin.json"
  done < <(ls -1t "$TSC_TREE_SEED_DIR"/*.tsbuildinfo 2>/dev/null | tail -n +$(( TSC_TREE_SEED_KEEP + 1 )))
}
