/**
 * `merge-train-queue.mjs enqueue` on a kernel branch: a behavioural kernel change enqueues only with its pre-landing R3-05
 * review (KERNEL-REVIEW-FIRST a). The dispatcher runs that review before it enqueues; a hand-enqueued branch (a handoff
 * override) must already carry it. Nothing is stamped here and nothing is reviewed after landing.
 *
 *   - no kernel-lane file in `main...<sha>`: enqueue, no child runs;
 *   - else the merge train's own range verdict (`trainKernelReview`: a covering `Reviewed-by:`, or only format- /
 *     emit-equivalent edits) in a scratch worktree at `--sha`, plus no open `Post-review: pending` trailer (that ID names a
 *     review nobody ran);
 *   - a red verdict refuses (not retryable: dispatch the branch with --kernel-review); a run that reached no verdict
 *     refuses as retryable, never a pass.
 */
import { existsSync, realpathSync, symlinkSync } from 'node:fs'
import { join } from 'node:path'
import { isTrainSpecialPath, kernelLaneOf } from './kernel-lane.mts'
import { spawnSync } from 'node:child_process'
import { stampedPendingProblem } from './kovo-dispatch-kernel-review-gates.mts'
import { KERNEL_REVIEW_BASE } from './kovo-dispatch-kernel-review-lane.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { withTempWorktree } from './merge-infra-temp-worktree.mts'
import { trainKernelReview } from './merge-train-kernel-review.mts'

type Env = Record<string, string | undefined>

/** What `enqueue` does next: enqueue the head as given, or refuse. */
export type KernelEnqueueDecision =
  | { readonly kind: 'enqueue' }
  | { readonly kind: 'refused'; readonly retryable: boolean; readonly line: string }

const SCRATCH_PREFIX = 'kovo-enqueue-kernel-lane-'
const SHORT = 12

/** The scratch worktree shares the repo's installed dependencies (the checkers import them). */
function linkModules(repo: string, wt: string): void {
  const modules = join(repo, 'node_modules')
  if (existsSync(modules) && !existsSync(join(wt, 'node_modules')))
    symlinkSync(realpathSync(modules), join(wt, 'node_modules'))
}

export function runEnqueueKernelLane(
  req: { readonly repo: string; readonly branch: string; readonly sha: string; readonly env: Env },
  say: (line: string) => void,
): KernelEnqueueDecision {
  const { repo, branch, sha, env } = req
  const tag = `branch=${branch} sha=${sha.slice(0, SHORT)}`
  const refuse = (retryable: boolean, why: string): KernelEnqueueDecision => ({
    kind: 'refused',
    retryable,
    line: `KERNEL_REVIEW_ENQUEUE_REFUSED ${tag} retryable=${retryable ? 1 : 0} ${why}`,
  })
  const range = `${KERNEL_REVIEW_BASE}...${sha}`
  const diff = gitVerdict(
    trainGit(repo, ['diff', '--no-renames', '--name-only', '-z', range], env),
    `git diff ${range}`,
    [0],
  )
  if (diff.kind === 'infra_fault') return refuse(true, `${diff.fault}: ${diff.detail}`)
  const files = kernelLaneOf(repo, diff.stdout.split('\0').filter(Boolean))
  if (files.length === 0) return { kind: 'enqueue' }
  const decision = withTempWorktree(
    repo,
    sha,
    { prefix: SCRATCH_PREFIX, env },
    (wt): KernelEnqueueDecision => {
      linkModules(repo, wt)
      const special = files.filter(isTrainSpecialPath)
      const review = trainKernelReview({ worktree: wt, baseRef: KERNEL_REVIEW_BASE, special })
      if (!review.ok) return refuse(review.kind === 'infra_fault', review.note)
      const stamped = stampedPendingProblem({
        worktree: wt,
        spawnSync,
        env: env as NodeJS.ProcessEnv,
      })
      return stamped ? refuse(false, stamped) : { kind: 'enqueue' }
    },
    err => refuse(true, `scratch worktree at ${sha.slice(0, SHORT)}: ${err}`),
  )
  if (decision.kind === 'enqueue')
    say(`KERNEL_REVIEW_ENQUEUE ${tag} files=${files.length} reviewed=1`)
  return decision
}
