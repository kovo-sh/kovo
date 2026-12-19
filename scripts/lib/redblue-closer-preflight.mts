/**
 * Where an R3-05 post-merge closer's approval preflight runs (kernel-redblue-loop.mjs `verifyApproval`,
 * `--recut-from <M>`). The closer never lands from the immutable landing commit M: kernel-post-merge-review.mts
 * replays the reviewer's `M..HEAD` commits onto main (`recutCloserOnMain`) and enqueues that tip. So the pool
 * preflight gates that same replay onto the current main tip, under main's current tooling and static checks, and
 * never the stale tooling frozen at M (a main tooling fix would otherwise never reach a retried closer). The reviewer
 * still audits the exact `<base>..HEAD` diff at M; only the merge-readiness gate moves.
 *
 * One replay primitive: a throwaway branch at HEAD is recut by `recutCloserOnMain` itself (no second replay), then
 * deleted. The replayed commits stay in the object store; the pool placement pins them with its own transfer refs
 * (pool-scheduler `remote-exec --base-ref <sha>`). Any git fault or replay conflict is `failed`: the caller stops
 * without a verdict, never falling back to a preflight at M.
 */
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { type CloserRecut, recutCloserOnMain } from './post-merge-review-kernel-settle.mts'

/** Replay `from..HEAD` of `worktree` onto `refs/heads/main` without moving any existing ref. */
export function recutCloserPreflightTip(o: {
  readonly worktree: string
  readonly from: string
  readonly env: NodeJS.ProcessEnv
}): CloserRecut {
  const branch = `kovo-r305-preflight/${o.from.slice(0, 12)}-${randomBytes(4).toString('hex')}`
  const ref = `refs/heads/${branch}`
  const git = (args: readonly string[]): string | null => {
    const r = spawnSync('git', [...args], { cwd: o.worktree, env: o.env, encoding: 'utf8' })
    if (r.status === 0) return null
    return `git ${args.join(' ')} exit=${r.status ?? r.signal ?? r.error?.message}: ${String(r.stderr).trim().slice(-300)}`
  }
  const made = git(['update-ref', ref, 'HEAD', ''])
  if (made !== null) return { kind: 'failed', detail: made }
  const recut = recutCloserOnMain({ repoDir: o.worktree, env: o.env }, branch, o.from)
  const dropped = git(['update-ref', '-d', ref])
  if (dropped !== null) return { kind: 'failed', detail: dropped }
  return recut
}
