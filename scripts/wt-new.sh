#!/usr/bin/env bash
# Seeded worktree bootstrap (VELOCITY: c).
#
# Usage:
#   bash scripts/wt-new.sh [--reuse] [--no-tsc-seed] <branch> <worktree-dir> [base-ref=main]
#   bash scripts/wt-new.sh --seed-only [<worktree-dir>=.]
#
# Creates (or, with --reuse, re-attaches) a git worktree and makes it gate-ready in one step:
#   1. `git worktree add -b <branch> <dir> <base-ref>` (existing branch requires --reuse, which then
#      runs `git worktree add <dir> <branch>`, or is a no-op when <dir> is already that branch's worktree).
#   2. Symlinks <main-repo>/node_modules and <main-repo>/worker/node_modules into the worktree and keeps them,
#      `.kovo/` and `.kovo-handoff.json` excluded via <git-common-dir>/info/exclude (scripts/lib/link-worktree-deps.mts;
#      never `git add`-able, never untracked noise).
#   3. Seeds <dir>/.kovo/tsc.tsbuildinfo from the newest usable host seed ($KOVO_TSC_CACHE_FILE,
#      ${KOVO_TSC_CACHE_DIR:-~/.cache/kovo}/{gate-tsc,main}.tsbuildinfo) via scripts/lib/tsc-seed.mts (the same
#      installer worker-gate.sh uses), so the first `npx tsc --noEmit --incremental --tsBuildInfoFile
#      .kovo/tsc.tsbuildinfo` is warm (~5s, not ~28s).
#   4. Prints a 1-line summary with the incremental tsc command.
#
# --seed-only re-runs steps 2–3 on an existing worktree (e.g. a worker missing .kovo/tsc.tsbuildinfo).
# Exit codes: 0 ok, 1 git/worktree failure, 2 usage error.
set -euo pipefail

TSC_CMD='npx tsc --noEmit --incremental --tsBuildInfoFile .kovo/tsc.tsbuildinfo'

usage() { sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; }
die() { printf 'wt-new: %s\n' "$1" >&2; exit "${2:-1}"; }

reuse=0
seed_tsc=1
seed_only=0
positional=()
while (($#)); do
  case "$1" in
    --reuse) reuse=1 ;;
    --no-tsc-seed) seed_tsc=0 ;;
    --seed-only) seed_only=1 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; positional+=("$@"); break ;;
    -*) die "unknown option $1" 2 ;;
    *) positional+=("$1") ;;
  esac
  shift
done

# Resolve the main repository (owner of the shared .git dir) from wherever we are invoked.
common_dir="$(git rev-parse --path-format=absolute --git-common-dir 2>/dev/null)" || die "not inside a git repository"
main_repo="$(cd "$common_dir/.." && pwd -P)"

# Resolve through a symlinked wt-new.sh (fixture repos link it in) so lib/ is the real script's sibling.
WT_NEW_SELF="$(readlink -f -- "${BASH_SOURCE[0]}" 2>/dev/null || echo "${BASH_SOURCE[0]}")"
SCRIPT_LIB="$(cd "$(dirname "$WT_NEW_SELF")" && pwd -P)/lib"

# Install the newest usable host seed via scripts/lib/tsc-seed.mts (exact `.origin.json` re-anchoring + TS version
# check). Prints the installed seed path, kept-local, none, or invalid-seed (every candidate rejected).
seed_tsbuildinfo() {
  local wt="$1" out
  local candidates=()
  [[ -n "${KOVO_TSC_CACHE_FILE:-}" ]] && candidates+=("$KOVO_TSC_CACHE_FILE")
  candidates+=("${KOVO_GATE_TSC_CACHE:-${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}/gate-tsc.tsbuildinfo}")
  candidates+=("${KOVO_TSC_CACHE_DIR:-${HOME}/.cache/kovo}/main.tsbuildinfo")
  out="$(node "$SCRIPT_LIB/tsc-seed.mts" install --root "$wt" --local "$wt/.kovo/tsc.tsbuildinfo" \
    --keep-newer-local "${candidates[@]}")" || true
  case "$out" in
    installed=*) echo "${out#installed=}" ;;
    kept-local|none) echo "$out" ;;
    *) echo "invalid-seed" ;;
  esac
}

prepare_worktree() {
  local wt="$1" links seed="skipped"
  links="$(node "$SCRIPT_LIB/link-worktree-deps.mts" --source "$main_repo" --wt "$wt")" \
    || die "linking node_modules into $wt failed"
  [[ " $links " == *" node_modules=conflict "* ]] \
    && printf 'wt-new: warning: %s/node_modules is a symlink to a different tree; left untouched\n' "$wt" >&2
  [[ " $links " == *" worker/node_modules=conflict "* ]] \
    && printf 'wt-new: warning: %s/worker/node_modules is a symlink to a different tree; left untouched\n' "$wt" >&2
  (( seed_tsc == 1 )) && seed="$(seed_tsbuildinfo "$wt")"
  PREP_SUMMARY="$links tsc-seed=$seed"
}

if (( seed_only == 1 )); then
  (( ${#positional[@]} <= 1 )) || die "--seed-only takes at most one <worktree-dir>" 2
  wt_dir="${positional[0]:-.}"
  [[ -d "$wt_dir" ]] || die "worktree dir '$wt_dir' does not exist" 2
  wt_abs="$(cd "$wt_dir" && pwd -P)"
  prepare_worktree "$wt_abs"
  printf 'wt-new: seeded %s (%s) -> cd %s && %s\n' "$wt_abs" "$PREP_SUMMARY" "$wt_abs" "$TSC_CMD"
  exit 0
fi

(( ${#positional[@]} >= 2 && ${#positional[@]} <= 3 )) || { usage >&2; exit 2; }
branch="${positional[0]}"
wt_dir="${positional[1]}"
base_ref="${positional[2]:-main}"

git check-ref-format --branch "$branch" >/dev/null 2>&1 || die "invalid branch name '$branch'" 2

branch_exists=0
git show-ref --verify --quiet "refs/heads/$branch" && branch_exists=1

# Is <wt_dir> already a registered worktree (and on which branch)?
existing_wt_branch=""
if [[ -d "$wt_dir" ]]; then
  wt_probe="$(cd "$wt_dir" && pwd -P)"
  existing_wt_branch="$(git worktree list --porcelain | awk -v d="$wt_probe" '
    $1 == "worktree" { cur = substr($0, 10) }
    $1 == "branch" && cur == d { b = substr($0, 8); sub("^refs/heads/", "", b); print b }')"
fi

action=""
if [[ -n "$existing_wt_branch" ]]; then
  [[ "$existing_wt_branch" == "$branch" ]] || die "'$wt_dir' is already a worktree for branch '$existing_wt_branch'"
  (( reuse == 1 )) || die "'$wt_dir' already exists as the worktree for '$branch' (pass --reuse to re-seed it)"
  action="reused"
elif [[ -e "$wt_dir" ]] && [[ -n "$(ls -A "$wt_dir" 2>/dev/null)" ]]; then
  die "'$wt_dir' exists and is not an empty directory"
elif (( branch_exists == 1 )); then
  (( reuse == 1 )) || die "branch '$branch' already exists (pass --reuse to attach a worktree to it)"
  git worktree add --quiet "$(realpath -m "$wt_dir")" "$branch" >&2 || die "git worktree add failed"
  action="attached"
else
  git rev-parse --verify --quiet "${base_ref}^{commit}" >/dev/null || die "base ref '$base_ref' does not resolve to a commit" 2
  git worktree add --quiet -b "$branch" "$(realpath -m "$wt_dir")" "$base_ref" >&2 || die "git worktree add failed"
  action="created"
fi

wt_abs="$(cd "$wt_dir" && pwd -P)"
prepare_worktree "$wt_abs"
head_sha="$(git -C "$wt_abs" rev-parse --short HEAD)"
printf 'wt-new: %s %s @ %s (base %s, HEAD %s; %s) -> cd %s && %s\n' \
  "$action" "$branch" "$wt_abs" "$base_ref" "$head_sha" "$PREP_SUMMARY" "$wt_abs" "$TSC_CMD"
