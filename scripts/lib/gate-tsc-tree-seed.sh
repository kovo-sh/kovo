# shellcheck shell=bash
# Tree-keyed incremental-tsc seeds for scripts/worker-gate.sh (sourced; needs TSC_CACHE_DIR, TSC_LOCAL_BUILDINFO,
# tsc_seed_buildinfo, tsc_publish_buildinfo).
#
# Every green gate on a pool node publishes its buildinfo under the TREE it typechecked
# (`$TSC_CACHE_DIR/gate-tsc-trees/<tree>.tsbuildinfo` + `.origin.json` sidecar via scripts/lib/tsc-seed.mts). A merge
# gate's base is usually the tip an earlier gate on this node just passed, so seeding from `<base tree>` leaves tsc
# only the batch diff to recheck. With 3-4 pool nodes the node running a gate has often not gated that exact base, so
# an exact miss installs the NEAREST ANCESTOR seed instead: the first tree on the base's first-parent history (the
# main tips this node already gated) that has a local seed. Only with neither (or the installer rejects them) does
# the install fall through to the host gate cache / main seed chain (on a remote gate: the coordinator's shipped main
# seed) and finally a cold FULL `tsc`: the typecheck always runs, it is never skipped. TypeScript re-validates every
# file hash, so a seed is only ever less warm, never wrong.
#
# Interface: tsc_tree_seed_install, tsc_tree_seed_publish.

TSC_TREE_SEED_DIR="${TSC_CACHE_DIR:-${HOME}/.cache/kovo}/gate-tsc-trees"
# Disk bound only (each seed is a full-program buildinfo): the newest seeds are kept, older ones pruned.
# kovo-cap: physical:GATE_TSC_TREE_SEEDS_PER_NODE
TSC_TREE_SEED_KEEP=6
# How many first-parent ancestors of the base are probed for a seed (KEEP seeds can never be further apart than the
# gates that published them; a deeper miss falls through to the seed chain).
# kovo-cap: physical:GATE_TSC_TREE_SEED_ANCESTOR_WALK
TSC_TREE_SEED_WALK=64

tsc_tree_seed_path() {
  local tree
  tree="$(git rev-parse --verify --quiet "${1}^{tree}" 2>/dev/null)" || return 1
  [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || return 1
  printf '%s/%s.tsbuildinfo\n' "$TSC_TREE_SEED_DIR" "$tree"
}

# Seed the local buildinfo from the base tree's seed, else from the nearest seeded first-parent ancestor tree.
# Returns 1 on a miss (caller continues its seed chain).
tsc_tree_seed_install() {
  local base="${KOVO_GATE_BASE_REF:-}" tree dist=0
  [[ -n "$base" ]] && git rev-parse --verify --quiet "${base}^{commit}" >/dev/null 2>&1 || return 1
  while IFS= read -r tree; do
    [[ "$tree" =~ ^[0-9a-f]{40}$ && -f "$TSC_TREE_SEED_DIR/$tree.tsbuildinfo" ]] || { dist=$(( dist + 1 )); continue; }
    if ! tsc_seed_buildinfo "$TSC_TREE_SEED_DIR/$tree.tsbuildinfo"; then
      echo "typecheck: tree seed ${tree:0:12} rejected; trying the next ancestor" >&2
      dist=$(( dist + 1 )); continue
    fi
    if (( dist == 0 )); then echo "typecheck: seeded from base tree ${tree:0:12}"
    else echo "typecheck: seeded from nearest tree ${tree:0:12} (ancestor distance ${dist})"; fi
    return 0
  done < <(git log --first-parent --format=%T -n "$TSC_TREE_SEED_WALK" "$base" -- 2>/dev/null)
  echo "typecheck: no tree seed for base ${base:0:12} (cache miss; continuing the seed chain)"
  return 1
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
