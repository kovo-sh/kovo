# shellcheck shell=bash
# Tsc seed selection + tree-keyed seed store for scripts/worker-gate.sh (sourced; needs ROOT, TSC_CACHE_DIR,
# TSC_CACHE_FILE, TSC_GATE_CACHE_FILE, tsc_seed_buildinfo, tsc_publish_buildinfo).
#
# Every green gate on a pool node publishes its buildinfo under the TREE it typechecked
# (`$TSC_CACHE_DIR/gate-tsc-trees/<tree>.tsbuildinfo` + `.origin.json` sidecar via scripts/lib/tsc-seed.mts). A remote
# gate is also shipped the coordinator's main seed (`KOVO_GATE_TSC_CACHE`, scripts/lib/remote-tsc-seed.mts) with a
# `<seed>.sha` stamp: line 1 = the commit it typechecked, line 2 = `lock=<sha256 of the installed hidden lockfiles>`.
#
# The node's own main seed ($TSC_CACHE_FILE, stamped by tsc_seed_publish_stamped or a remote pull-back) is ranked too.
# tsc_seed_select is the ONE ranking of those sources by exactness: it walks the base's first-parent history and
# installs the first seed whose tree is on it, i.e. an exact base-tree seed (distance 0) from any source beats any
# ancestor, and between ancestors the closer one wins (a tie prefers the node's tree store). A stamped seed (main or
# shipped) whose stamp is missing, unresolvable, or whose lock hash differs from this checkout's node_modules is not
# exact and is left to the caller's fallback chain (unstamped gate cache, main seed, cold). TypeScript re-validates
# every file hash, so a seed is only ever less warm, never wrong; the typecheck always runs.
#
# Interface: tsc_seed_select (sets TSC_SEED_KIND / TSC_SEED_DIST / TSC_SEED_TREE), tsc_tree_seed_publish,
# tsc_seed_publish_stamped.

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

# Tree of a stamped seed file when its stamp names a commit this repo has AND its lock hash matches this checkout.
# Usage: tsc_stamped_seed_tree <seed file> <label>
tsc_stamped_seed_tree() {
  local seed="$1" stamp="${1}.sha" sha lock tree
  [[ -s "$seed" && -s "$stamp" ]] || return 1
  sha="$(sed -n 1p "$stamp")"; lock="$(sed -n 's/^lock=//p' "$stamp" | head -n1)"
  [[ "$sha" =~ ^[0-9a-f]{40}$ ]] || return 1
  if [[ -z "$lock" || "$lock" != "$(tsc_seed_lock_hash)" ]]; then
    echo "typecheck: $2 seed lock hash differs from this checkout (non-exact)" >&2; return 1
  fi
  tree="$(git rev-parse --verify --quiet "${sha}^{tree}" 2>/dev/null)" && [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || return 1
  printf '%s\n' "$tree"
}

# Install the closest seed on the base's first-parent history. Candidates, in tie order: the node tree store
# (`local`), the node's stamped main seed $TSC_CACHE_FILE (`main`), the stamped shipped/gate cache (`shipped`).
# Sets TSC_SEED_KIND=<exact|ancestor>-<local|main|shipped>, TSC_SEED_DIST, TSC_SEED_TREE; returns 1 on a miss.
tsc_seed_select() {
  local base="${KOVO_GATE_BASE_REF:-}" tree dist=0 i file t
  [[ -n "$base" ]] && git rev-parse --verify --quiet "${base}^{commit}" >/dev/null 2>&1 || return 1
  local -a srcs=(local) files=("") trees=("")
  if [[ -n "${TSC_CACHE_FILE:-}" && "$TSC_CACHE_FILE" != "$TSC_GATE_CACHE_FILE" ]] \
    && t="$(tsc_stamped_seed_tree "$TSC_CACHE_FILE" main)"; then
    srcs+=(main); files+=("$TSC_CACHE_FILE"); trees+=("$t")
  fi
  if t="$(tsc_stamped_seed_tree "$TSC_GATE_CACHE_FILE" shipped)"; then
    srcs+=(shipped); files+=("$TSC_GATE_CACHE_FILE"); trees+=("$t")
  fi
  while IFS= read -r tree; do
    [[ "$tree" =~ ^[0-9a-f]{40}$ ]] || { dist=$(( dist + 1 )); continue; }
    for i in "${!srcs[@]}"; do
      if (( i == 0 )); then file="$TSC_TREE_SEED_DIR/$tree.tsbuildinfo"; [[ -f "$file" ]] || continue
      else file="${files[i]}"; [[ "$tree" == "${trees[i]}" ]] || continue; trees[i]=""
      fi
      if ! tsc_seed_buildinfo "$file"; then
        echo "typecheck: ${srcs[i]} seed for tree ${tree:0:12} rejected; trying the next candidate" >&2; continue
      fi
      if (( dist == 0 )); then TSC_SEED_KIND="exact-${srcs[i]}"; else TSC_SEED_KIND="ancestor-${srcs[i]}"; fi
      TSC_SEED_DIST=$dist; TSC_SEED_TREE="$tree"
      return 0
    done
    dist=$(( dist + 1 ))
  done < <(git log --first-parent --format=%T -n "$TSC_TREE_SEED_WALK" "$base" -- 2>/dev/null)
  return 1
}

# Publish the green local buildinfo to seed file <to> with a rankable stamp: line 1 = <sha>, line 2 = `lock=<hash>`
# (empty when node_modules has no hidden lockfile => never ranked exact). Usage: tsc_seed_publish_stamped <to> <sha>
tsc_seed_publish_stamped() {
  local lock
  tsc_publish_buildinfo "$1" "$2" || return 1
  [[ -n "$2" ]] || return 0
  lock="$(tsc_seed_lock_hash)" || lock=""
  printf '%s\nlock=%s\n' "$2" "$lock" >"$1.sha.tmp" && mv -f -- "$1.sha.tmp" "$1.sha"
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
