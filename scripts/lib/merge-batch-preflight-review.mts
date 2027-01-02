/**
 * merge-batch preflight R3-05 reviews: the checks of one composition, run beside each other (`createPreflightChecks`),
 * and the settlement of a `violation`. Preflight merges batch members one after another into ONE worktree, so member N's review base `pre` already carries the merges of earlier siblings that passed (their
 * `Reviewed-by` trailers, corpus cases). A refusal seen on top of siblings is blamed on the
 * member only when it reproduces solo on `startBase`: a sibling-induced refusal re-queues (GATE_UNAVAILABLE, uncharged), since
 * the siblings may still fail their gate and never land. A member reviewed directly on `startBase` (the first one, or
 * any member once every earlier sibling was reset away) needs no re-check: its refusal is already solo.
 */
import { preflightReviewStatus } from './merge-batch-gate-exit.mts'
import { git } from './merge-batch-git.mts'
import { preflightMergeStep } from './merge-batch-git-verdict.mts'
import type { KernelReview } from './merge-batch-run-state.mts'
import {
  assertNever,
  type InfraFault,
  type KernelReviewResult,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import { resolveManifestConflictInChild } from './merge-train-compose-child.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'

type Member = { readonly name: string; readonly sha: string }

/**
 * The R3-05 reviews of one composition, each of its member's merge commit: no check needs a worktree of its own here.
 * `end` stops every check that has not answered and returns when none runs.
 */
export function createPreflightChecks(o: {
  readonly repo: string
  readonly kernelReview: KernelReview
}) {
  const stop = new AbortController()
  const ended: Promise<unknown>[] = []
  const review = async (base: string, commit: string, branch: string) =>
    o.kernelReview({ kind: 'commit', repo: o.repo, commit, base, branch, stop: stop.signal })
  return {
    /** Review `base..head`, the range `branch`'s merge made. */
    start(r: {
      readonly branch: string
      readonly base: string
      readonly head: string
    }): Promise<TrainKernelReview> {
      const answer = review(r.base, r.head, r.branch)
      ended.push(Promise.allSettled([answer])) // also keeps an unread rejection from ending the process
      return answer
    },
    async end(): Promise<void> {
      stop.abort()
      await Promise.all(ended)
    },
  }
}

/**
 * Terminal block of the member; a re-queue (never blamed) charged to the member's head with the fault kind its
 * MERGE_INFRA_FAULT line carries (the solo re-check itself faulted); or a `sibling_requeue`: the refusal came from the
 * earlier batch siblings (solo conflict / solo pass), so the row names no head and settleRow re-queues it uncharged.
 */
export type PreflightViolationDecision =
  | { readonly kind: 'blocked'; readonly status: 'BLOCKED_KERNEL_REVIEW'; readonly note: string }
  | { readonly kind: 'requeue'; readonly fault: InfraFault; readonly note: string }
  | { readonly kind: 'sibling_requeue'; readonly note: string }

/**
 * Settle a preflight review `violation` (`note`) of `member`, reviewed on `pre` in `worktree` (HEAD = `pre` on entry
 * and on return). When `pre` != `startBase`, the member is re-merged and re-reviewed solo on `startBase`.
 */
export async function settlePreflightViolation(o: {
  readonly repo: string
  readonly worktree: string
  readonly startBase: string
  readonly pre: string
  readonly member: Member
  readonly env: Record<string, string | undefined>
  readonly note: string
  readonly kernelReview: (r: {
    readonly kind: 'commit'
    readonly repo: string
    readonly commit: string
    readonly base: string
    readonly branch: string
    readonly stop: null
  }) => KernelReviewResult | Promise<KernelReviewResult>
}): Promise<PreflightViolationDecision> {
  if (o.pre === o.startBase) return { kind: 'blocked', ...preflightReviewStatus({ note: o.note }) }
  const requeue = (fault: InfraFault, why: string): PreflightViolationDecision => ({
    kind: 'requeue',
    fault,
    note: `preflight R3-05 review ${why}`,
  })
  const siblingRequeue = (why: string): PreflightViolationDecision => ({
    kind: 'sibling_requeue',
    note: `preflight R3-05 review ${why}`,
  })
  const { worktree, startBase, member } = o
  try {
    git(worktree, ['reset', '--hard', '-q', startBase])
    const pm = await preflightMergeStep({
      worktree,
      base: startBase,
      branch: member,
      depsSource: o.repo,
      env: o.env,
      resolve: resolveManifestConflictInChild,
    })
    switch (pm.kind) {
      case 'fault':
        return requeue(pm.fault, `solo re-merge faulted: ${pm.detail}`)
      case 'conflict': // merges only on top of siblings: its refusal is theirs too
        return siblingRequeue(
          `refused on top of earlier batch siblings (${o.note}); solo merge conflicts`,
        )
      case 'merged':
        break
      default:
        return assertNever(pm)
    }
    const solo = reviewOutcome(
      await o.kernelReview({
        kind: 'commit',
        repo: o.repo,
        commit: git(worktree, ['rev-parse', 'HEAD']).out,
        base: startBase,
        branch: member.name,
        stop: null,
      }),
    )
    switch (solo.kind) {
      case 'violation':
        return { kind: 'blocked', ...preflightReviewStatus({ note: solo.note }) }
      case 'pass':
        return siblingRequeue(
          `refused only on top of earlier batch siblings (${o.note}); solo review passes`,
        )
      case 'infra_fault':
        return requeue(solo.fault, `solo re-review faulted: ${solo.detail}`)
      default:
        return assertNever(solo)
    }
  } catch (err) {
    return requeue(
      'setup',
      `solo re-review setup failed: ${err instanceof Error ? err.message : String(err)}`,
    )
  } finally {
    git(worktree, ['merge', '--abort'], { allowFail: true })
    git(worktree, ['reset', '--hard', '-q', o.pre]) // throws: a worktree off `pre` must never take the next member
  }
}
