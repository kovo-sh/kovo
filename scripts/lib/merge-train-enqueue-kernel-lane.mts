/**
 * `merge-train-queue.mjs enqueue --kernel-post-review`: a hand-enqueued kernel branch (a dispatcher handoff override
 * reaches the train by hand) runs the SAME R3-05 async post-review lane the dispatcher's job-done seam runs
 * (`runPostMergeKernelLane`, kernel-async-post-review.mts: range gate, clean-twin fuzz pre-check, one empty
 * `Post-review: pending <id>` commit) instead of an operator's hand-made trailer commit.
 *
 * The lane runs in a scratch detached worktree at `--sha` (merge-infra-temp-worktree.mts), which must be the branch
 * tip. Its typed outcome keeps its meaning here:
 *   - ok, nothing stamped (the range gate already passes): enqueue the original sha unchanged;
 *   - ok, stamped: fast-forward `refs/heads/<branch>` from `--sha` to the stamped head with a compare-and-swap
 *     `update-ref` (never a force update; a branch that moved meanwhile refuses), then enqueue the stamped head;
 *   - `verdict` failure: refuse with the checker's reason (not retryable);
 *   - `infra_fault`: refuse as retryable, never a pass; nothing stamped on the branch.
 * The async Opus review still closes the landed ID after landing (post-land-orchestrator).
 */
import { spawnSync } from 'node:child_process'
import { existsSync, realpathSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import {
  laneInfraFault,
  type PostMergeLaneDeps,
  type PostMergeLaneJob,
  type PostMergeLaneResult,
  runPostMergeKernelLane,
} from './kernel-async-post-review.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { withTempWorktree } from './merge-infra-temp-worktree.mts'

type Env = Record<string, string | undefined>
export type KernelLane = (job: PostMergeLaneJob, deps: PostMergeLaneDeps) => PostMergeLaneResult

/** What `enqueue` does next: enqueue `sha` (the stamped head or the unchanged original), or refuse. */
export type KernelEnqueueDecision =
  | { readonly kind: 'enqueue'; readonly sha: string; readonly postReviewId: string | null }
  | { readonly kind: 'refused'; readonly retryable: boolean; readonly line: string }

const SCRATCH_PREFIX = 'kovo-enqueue-kernel-lane-'
const SHORT = 12

function git(repo: string, args: readonly string[], env: Env) {
  const r = spawnSync('git', ['-c', 'rerere.enabled=false', ...args], {
    cwd: repo,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(env),
  })
  const why = (r.stderr || r.error?.message || `exit ${String(r.status)}`).trim()
  return { ok: r.status === 0, out: (r.stdout || '').trim(), why }
}

/** The scratch worktree shares the repo's installed dependencies (the checkers import them). */
function linkModules(repo: string, wt: string): void {
  const modules = join(repo, 'node_modules')
  if (existsSync(modules) && !existsSync(join(wt, 'node_modules')))
    symlinkSync(realpathSync(modules), join(wt, 'node_modules'))
}

export function runEnqueueKernelLane(
  req: {
    readonly repo: string
    readonly branch: string
    readonly sha: string
    readonly stream: string
    readonly env: Env
  },
  deps: { readonly lane?: KernelLane; readonly say: (line: string) => void },
): KernelEnqueueDecision {
  const { repo, branch, sha, env } = req
  const say = deps.say
  const tag = `branch=${branch} sha=${sha.slice(0, SHORT)}`
  const refuse = (retryable: boolean, why: string): KernelEnqueueDecision => ({
    kind: 'refused',
    retryable,
    line: `KERNEL_POST_REVIEW_ENQUEUE_REFUSED ${tag} retryable=${retryable ? 1 : 0} ${why}`,
  })
  const ref = `refs/heads/${branch}`
  const tip = git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], env)
  if (!tip.ok) return refuse(false, `no branch ${branch}`)
  if (tip.out !== sha)
    return refuse(false, `branch tip ${tip.out.slice(0, SHORT)} is not --sha: the branch moved`)
  const lane = deps.lane ?? runPostMergeKernelLane
  const result = withTempWorktree(
    repo,
    sha,
    { prefix: SCRATCH_PREFIX, env },
    (wt): PostMergeLaneResult => {
      linkModules(repo, wt)
      return lane({ stream: req.stream, branch, localWorktree: wt }, { repoRoot: repo, env, say })
    },
    err => laneInfraFault(`scratch worktree at ${sha.slice(0, SHORT)}: ${err}`),
  )
  if (!result.ok) return refuse(result.kind === 'infra_fault', `${result.detail}: ${result.reason}`)
  if (result.postReviewId === null) {
    if (result.head !== sha)
      return refuse(false, `lane stamped nothing yet reports head ${result.head.slice(0, SHORT)}`)
    say(`KERNEL_POST_REVIEW_ENQUEUE ${tag} stamped=none (range gate already passes)`)
    return { kind: 'enqueue', sha, postReviewId: null }
  }
  const head = result.head
  const ff = git(repo, ['merge-base', '--is-ancestor', sha, head], env)
  if (!ff.ok) return refuse(false, `stamped head ${head.slice(0, SHORT)} does not descend from --sha`)
  const msg = `merge-train enqueue: Post-review: pending ${result.postReviewId}`
  const moved = git(repo, ['update-ref', '-m', msg, ref, head, sha], env)
  if (!moved.ok) return refuse(false, `fast-forward to ${head.slice(0, SHORT)} refused: ${moved.why}`)
  say(
    `KERNEL_POST_REVIEW_ENQUEUE ${tag} stamped=${head.slice(0, SHORT)} ` +
      `id=${result.postReviewId} (branch fast-forwarded)`,
  )
  return { kind: 'enqueue', sha: head, postReviewId: result.postReviewId }
}
