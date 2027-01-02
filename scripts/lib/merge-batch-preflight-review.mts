/**
 * merge-batch preflight R3-05 reviews: the checks of one composition, run beside each other (`createPreflightChecks`),
 * and the settlement of a `violation`. Preflight merges batch members one after another into ONE worktree, so member N's review base `pre` already carries the merges of earlier siblings that passed (their
 * `Reviewed-by` trailers, corpus cases). A refusal seen on top of siblings is blamed on the
 * member only when it reproduces solo on `startBase`: a sibling-induced refusal re-queues (GATE_UNAVAILABLE, uncharged), since
 * the siblings may still fail their gate and never land. A member reviewed directly on `startBase` (the first one, or
 * any member once every earlier sibling was reset away) needs no re-check: its refusal is already solo.
 */
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { preflightReviewStatus } from './merge-batch-gate-exit.mts'
import { git } from './merge-batch-git.mts'
import { preflightMergeStep } from './merge-batch-git-verdict.mts'
import type { KernelReview } from './merge-batch-run-state.mts'
import { closeTempWorktree } from './merge-infra-temp-worktree.mts'
import {
  assertNever,
  childVerdict,
  foldInfraVerdict,
  type InfraFault,
  type KernelReviewResult,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import { resolveManifestConflictInChild } from './merge-train-compose-child.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'
import { runTrainChild, stderrLine } from './merge-train-kernel-review-child.mts'

type Member = { readonly name: string; readonly sha: string }

/** The tree a check reads: a worktree nothing moves while it runs, or (`OWN_TREE`) one made for it at its commit. */
type CheckTree = { readonly kind: 'shared'; readonly worktree: string } | { readonly kind: 'own' }
export const OWN_TREE = { kind: 'own' } as const satisfies CheckTree

/** `git worktree ...` of a whole checkout takes seconds: in a child, so the consumer's event loop keeps answering. */
async function worktreeGit(repo: string, args: readonly string[]): Promise<string | null> {
  const end = await runTrainChild({
    argv: ['git', 'worktree', ...args],
    cwd: repo,
    env: process.env,
    say: stderrLine,
    stop: null,
  })
  return foldInfraVerdict(
    childVerdict(end.exit, `git worktree ${args[0]}`, code => code),
    {
      conclusive: code => (code === 0 ? null : `exit ${code}: ${end.tail}`),
      inconclusive: (_fault, detail) => `${detail}: ${end.tail}`,
    },
  )
}

async function removeTree(repo: string, wt: string): Promise<void> {
  try {
    const failed = await worktreeGit(repo, ['remove', '--force', wt])
    if (failed !== null || existsSync(wt)) closeTempWorktree(repo, wt, ensureKovoTmpEnv())
  } catch (err) {
    stderrLine(`merge-batch: warning: preflight worktree ${wt} not removed: ${String(err)}`)
  }
}

async function addTree(repo: string, commit: string): Promise<string> {
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-pre-check-'))
  rmSync(wt, { recursive: true, force: true })
  const failed = await worktreeGit(repo, ['add', '--quiet', '--detach', wt, commit])
  if (failed === null) return wt
  await removeTree(repo, wt)
  throw new Error(`preflight review worktree at ${commit} failed: ${failed}`)
}

/**
 * The R3-05 reviews of one composition. `start` returns once the check is under way, so the next merge can go on;
 * `end` stops every check that has not answered and returns when none runs and no tree made here is left.
 */
export function createPreflightChecks(o: {
  readonly repo: string
  readonly kernelReview: KernelReview
}) {
  const stop = new AbortController()
  const ended: Promise<unknown>[] = []
  const review = async (base: string, branch: string, worktree: string) =>
    o.kernelReview({ repo: o.repo, worktree, base, branch, stop: stop.signal })
  return {
    /** Review `base..head`, the range `branch`'s merge made. */
    async start(r: {
      readonly branch: string
      readonly base: string
      readonly head: string
      readonly tree: CheckTree
    }): Promise<{ readonly answer: Promise<TrainKernelReview> }> {
      const own = r.tree.kind === 'own'
      const worktree = r.tree.kind === 'own' ? await addTree(o.repo, r.head) : r.tree.worktree
      const answer = review(r.base, r.branch, worktree)
      const settled = Promise.allSettled([answer]) // also keeps an unread rejection from ending the process
      ended.push(own ? settled.then(() => removeTree(o.repo, worktree)) : settled)
      return { answer }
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
    readonly repo: string
    readonly worktree: string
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
        repo: o.repo,
        worktree,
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
