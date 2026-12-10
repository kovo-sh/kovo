/**
 * pool-remote-worktree: the worktree a dispatched pool job works in, resolved ON THE EXECUTING NODE.
 *
 * kovo-dispatch ships one `bash -c` job command that may run locally or on any pool node. A coordinator-absolute
 * worktree path (`/home/<coordinator>/guardian-lab/worktrees/<stream>`) is meaningless on a remote node, whose job
 * already runs in the isolated worktree pool-scheduler created (its cwd). The job command therefore binds
 * `KOVO_JOB_WORKTREE` at run time: the coordinator's path locally, `$PWD` when `KOVO_POOL_REMOTE=1`. The flag stays
 * on the argv (remote nodes may run an older `worker-exec` that requires `--local-worktree` for implement jobs and
 * ignores its value remotely), but it never carries a coordinator path off the coordinator.
 */

/** Shell variable the job command binds to the executing node's worktree. */
export const JOB_WORKTREE_VAR = 'KOVO_JOB_WORKTREE'
/** argv word (already shell-ready, never re-quoted) that expands to the executing node's worktree. */
export const JOB_WORKTREE_ARG = `"$${JOB_WORKTREE_VAR}"`

const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/** POSIX sh line binding JOB_WORKTREE_VAR: `localWorktree` on the coordinator, the job's cwd on a pool node. */
export function jobWorktreeShellLine(localWorktree: string): string {
  if (!localWorktree.startsWith('/')) {
    throw new TypeError(`local worktree must be absolute: ${JSON.stringify(localWorktree)}`)
  }
  return (
    `${JOB_WORKTREE_VAR}=${shellQuote(localWorktree)}; ` +
    `if [ "\${KOVO_POOL_REMOTE:-0}" = 1 ]; then ${JOB_WORKTREE_VAR}="$PWD"; fi`
  )
}
