/**
 * Stale `kovo-job-*` ref sweep (CUT-TOKEN-AND-CACHE-WASTE c-prune-only). pool-scheduler `buildRemoteJobScript` creates
 * one `kovo-job-<runId>` branch per remote job (`<runId>` = `<Date.now() ms>-<pid>-<hex>`) and its cleanup trap
 * deletes it. That delete is skipped or fails when the job is SIGKILLed / its ssh session drops (no trap) or the
 * worktree removal fails (the branch is still checked out), so hundreds of dead branches accumulated on pool nodes and
 * every in-job `git branch -a` dumped them into the model context.
 *
 * The same cleanup trap therefore runs `prune_stale_job_refs` after its own branch delete. It deletes a ref only when
 * ALL of these hold:
 *   - it is `refs/heads/kovo-job-<runId>` or `refs/remotes/<remote>/kovo-job-<runId>` with the exact runId grammar;
 *   - the runId's creation stamp (its 13-digit ms prefix) is older than STALE_JOB_REF_TTL_MS;
 *   - (local branches) it is not checked out in any `git worktree list` entry, and `git branch -D` itself still
 *     refuses a checked-out branch;
 *   - no `<tmpRoot>/kovo-remote-*` job dir is in the remote-tmp-gc `kept` state for it (`REMOTE_OUT_KEPT_FILE` names
 *     the branch): a KEEP_OUT=1 result's branch can be the only ref to its finished commits, even once unattached.
 * `main`, `agents/*`, any other name, a fresh job branch, and every checked-out branch are never touched. A failed
 * `git worktree list` / `for-each-ref` prunes nothing (fail closed). It prints one stderr line only when it acted:
 * `KOVO_STALE_JOB_REFS_PRUNED <n>` or `KOVO_STALE_JOB_REFS_PRUNE_FAILED <reason>`. It never changes the job's exit code.
 */
import { REMOTE_OUT_KEPT_FILE } from './remote-tmp-gc.mts'

/** Operator-approved TTL: a job branch younger than this is never pruned (no remote job outlives it unattached). */
export const STALE_JOB_REF_TTL_MS = 2 * 60 * 60 * 1000 // kovo-cap: physical:STALE_JOB_REF_SAFETY_TTL

export const STALE_JOB_REFS_PRUNED_MARKER = 'KOVO_STALE_JOB_REFS_PRUNED '
export const STALE_JOB_REFS_PRUNE_FAILED_MARKER = 'KOVO_STALE_JOB_REFS_PRUNE_FAILED '

/**
 * awk over `<checked-out refs>\n--\n<candidate refs>`: prints each stale, unattached kovo-job ref. Only an exact
 * `kovo-job-<13-digit ms>-<pid>-<hex>` leaf under refs/heads/ or refs/remotes/<one segment>/ ever qualifies.
 */
const STALE_JOB_REFS_AWK = [
  'phase == 0 && $0 == "--" { phase = 1; next }',
  'phase == 0 { if ($0 != "") active[$0] = 1; next }',
  '$0 !~ /^refs\\/(heads|remotes\\/[^\\/]+)\\/kovo-job-[0-9]+-[0-9]+-[0-9a-f]+$/ { next }',
  '{ leaf = $0; sub(/^.*\\/kovo-job-/, "", leaf); split(leaf, p, "-")',
  '  if (length(p[1]) != 13) next',
  '  if (now - p[1] <= ttl) next',
  '  if ($0 in active) next',
  '  print }',
].join('\n')

/** POSIX sh function `prune_stale_job_refs <repo> <tmpRoot>` (defined once; the cleanup trap calls it). */
const PRUNE_FUNCTION = `prune_stale_job_refs() (
  set +e
  repo=$1
  fail() { printf '\\n%s%s\\n' '${STALE_JOB_REFS_PRUNE_FAILED_MARKER}' "$1" >&2; exit 0; }
  active=$(git -C "$repo" worktree list --porcelain 2>/dev/null) || fail worktree_list
  active=$(printf '%s\\n' "$active" | sed -n 's/^branch //p')
  for kept in "$2"/kovo-remote-*/${REMOTE_OUT_KEPT_FILE}; do
    [ -e "$kept" ] || [ -L "$kept" ] || continue
    ref=$(cat "$kept") || fail kept_marker
    active=$(printf '%s\\n%s' "$active" "$ref")
  done
  refs=$(git -C "$repo" for-each-ref --format='%(refname)' 'refs/heads/kovo-job-*' 'refs/remotes/*/kovo-job-*' 2>/dev/null) \\
    || fail for_each_ref
  [ -n "$refs" ] || exit 0
  now=$(date +%s) || fail clock
  stale=$(printf '%s\\n--\\n%s\\n' "$active" "$refs" | awk -v now="\${now}000" -v ttl=${STALE_JOB_REF_TTL_MS} '${STALE_JOB_REFS_AWK}')
  [ -n "$stale" ] || exit 0
  n=0
  heads=$(printf '%s\\n' "$stale" | sed -n 's#^refs/heads/##p')
  if [ -n "$heads" ]; then
    d=$(printf '%s\\n' "$heads" | LC_ALL=C xargs git -C "$repo" branch -D 2>/dev/null | grep -c '^Deleted branch ')
    n=$((n + d))
  fi
  remotes=$(printf '%s\\n' "$stale" | grep '^refs/remotes/')
  if [ -n "$remotes" ]; then
    if printf '%s\\n' "$remotes" | sed 's/^/delete /' | git -C "$repo" update-ref --stdin 2>/dev/null; then
      n=$((n + $(printf '%s\\n' "$remotes" | grep -c .)))
    else fail update_ref
    fi
  fi
  if [ "$n" -gt 0 ]; then printf '\\n%s%s\\n' '${STALE_JOB_REFS_PRUNED_MARKER}' "$n" >&2; fi
)`

/** Remote job script lines defining the sweep (before `trap cleanup EXIT`). */
export function staleJobRefPruneDefinition(): string {
  return PRUNE_FUNCTION
}

/**
 * Cleanup-trap line: sweep `$REMOTE_REPO` (kept job dirs live beside `$REMOTE_TMP`) after the job's own branch delete;
 * never alters `rc`.
 */
export const STALE_JOB_REF_PRUNE_CALL =
  '  prune_stale_job_refs "$REMOTE_REPO" "${REMOTE_TMP%/*}" || true'
