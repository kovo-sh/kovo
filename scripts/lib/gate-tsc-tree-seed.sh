# shellcheck shell=bash
# Tsc seed selection + tree-keyed seed store for scripts/worker-gate.sh (sourced; needs ROOT, TSC_CACHE_DIR,
# TSC_GATE_CACHE_FILE, tsc_seed_buildinfo, tsc_publish_buildinfo).
#
# Every green gate on a pool node publishes its buildinfo under the TREE it typechecked
# (`$TSC_CACHE_DIR/gate-tsc-trees/<tree>.tsbuildinfo` + `.origin.json` sidecar via scripts/lib/tsc-seed.mts). A remote
# gate is also shipped the coordinator's main seed (`KOVO_GATE_TSC_CACHE`, scripts/lib/remote-tsc-seed.mts) with a
# `<seed>.sha` stamp: line 1 = the commit it typechecked, line 2 = `lock=<sha256 of the installed hidden lockfiles>`.
#
# tsc_seed_select is the ONE ranking of those two sources by exactness: it walks the base's first-parent history and
# installs the first seed whose tree is on it, i.e. an exact base-tree seed (distance 0) from either source beats any
# ancestor, and between ancestors the closer one wins (a tie prefers the node's own seed). A shipped seed whose stamp
# is missing, unresolvable, or whose lock hash differs from this checkout's node_modules has UNKNOWN exactness and is
# left to the caller's fallback chain (unstamped gate cache, main seed, cold). TypeScript re-validates every file
# hash, so a seed is only ever less warm, never wrong; the typecheck always runs.
#
# Interface: tsc_seed_select (sets TSC_SEED_KIND / TSC_SEED_DIST / TSC_SEED_TREE), tsc_tree_seed_publish.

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

# sha256 of this checkout's installed hidden lockfiles (node_modules, then worker/node_modules when present); the same
# bytes remote-tsc-seed.mts seedLockHash hashes. Fails when node_modules has no hidden lockfile.
tsc_seed_lock_hash() {
  local nm="$ROOT/node_modules/.package-lock.json" wnm="$ROOT/worker/node_modules/.package-lock.json" h
  [[ -r "$nm" ]] || return 1
  if [[ -r "$wnm" ]]; then h="$(cat -- "$nm" "$wnm" | sha256sum)"; else h="$(sha256sum <"$nm")"; fi
  printf '%s\n' "${h%% *}"
}

# Tree of the shipped seed when its stamp names a commit this repo has AND its lock hash matches this checkout.
tsc_shipped_seed_tree() {
  local stamp="${TSC_GATE_CACHE_FILE}.sha" sha lock tree
  [[ -s "$TSC_GATE_CACHE_FILE" && -s "$stamp" ]] || return 1
  sha="$(sed -n 1p "$stamp")"; lock="$(sed -n 's/^lock=//p' "$stamp" | head -n1)"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
  if [[ -z "$lock" || "$lock" != "$(tsc_seed_lock_hash)" ]]; then
    echo "typecheck: shipped seed lock hash differs from this checkout (non-exact)" >&2; return 1
  fi
  tree="$(git rev-parse --verify --quiet "${sha}^{tree}" 2>/dev/null)" && [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || return 1
  printf '%s\n' "$tree"
}

# Install the closest seed (node tree store or stamped shipped seed) on the base's first-parent history.
# Sets TSC_SEED_KIND=<exact|ancestor>-<local|shipped>, TSC_SEED_DIST, TSC_SEED_TREE; returns 1 on a miss.
tsc_seed_select() {
  local base="${KOVO_GATE_BASE_REF:-}" tree shipped="" dist=0 src file
  [[ -n "$base" ]] && git rev-parse --verify --quiet "${base}^{commit}" >/dev/null 2>&1 || return 1
  shipped="$(tsc_shipped_seed_tree)" || shipped=""
  while IFS= read -r tree; do
    [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || { dist=$(( dist + 1 )); continue; }
    for src in local shipped; do
      if [[ "$src" == local ]]; then file="$TSC_TREE_SEED_DIR/$tree.tsbuildinfo"; [[ -f "$file" ]] || continue
      else file="$TSC_GATE_CACHE_FILE"; [[ "$tree" == "$shipped" ]] || continue; shipped=""
      fi
      if ! tsc_seed_buildinfo "$file"; then
        echo "typecheck: ${src} seed for tree ${tree:0:12} rejected; trying the next candidate" >&2; continue
      fi
      if (( dist == 0 )); then TSC_SEED_KIND="exact-$src"; else TSC_SEED_KIND="ancestor-$src"; fi
      TSC_SEED_DIST=$dist; TSC_SEED_TREE="$tree"
      return 0
    done
    dist=$(( dist + 1 ))
  done < <(git log --first-parent --format=%T -n "$TSC_TREE_SEED_WALK" "$base" -- 2>/dev/null)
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
