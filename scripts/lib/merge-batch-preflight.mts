/**
 * merge-batch step 1 (scripts/merge-batch.mjs): which members may gate on a base. Each is resolved to its pinned head,
 * checked for superseded content and unlanded upstreams, merged in compose order in one throwaway worktree and put
 * through its own R3-05 kernel review. The reviews of one composition run beside each other, each on its own range and
 * commit; a refused member is taken out and everything composed on top of it is merged and reviewed again. A top-up runs
 * the same preflight for the tickets it joins to a red batch, and a landing whose tip holds a refused member runs it again
 * for its group (`admit`).
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { git } from './merge-batch-git.mts'
import { type PreflightStep, preflightMergeStep } from './merge-batch-git-verdict.mts'
import { leadsFirst } from './merge-batch-piggyback.mts'
import { resolvePending } from './merge-batch-pin.mts'
import { createPreflightChecks, settlePreflightViolation } from './merge-batch-preflight-review.mts'
import {
  type BatchOpts,
  type FaultRow,
  type KernelReview,
  type LandingTiming,
  type Made,
  type Member,
  type RawBatchOpts,
  type SetRow,
  short,
} from './merge-batch-run-state.mts'
import { kernelOnceLanded, type MemberReviews } from './merge-batch-member-reviews.mts'
import { batchConflictMessage } from './merge-conflict-message.mts'
import {
  assertNever,
  foldInfraVerdict,
  type InfraVerdict,
  type MergeOutcome,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import { resolveManifestConflictInChild } from './merge-train-compose-child.mts'
import type { TrainKernelReview } from './merge-train-kernel-review.mts'
import { findStaleReverts, formatStaleRevert } from './stale-revert-guard.mts'
import {
  type findUnlandedUpstreams as FindUnlandedUpstreams,
  formatUnlandedUpstream,
} from './unlanded-upstream-guard.mts'

/** One member of a composition; nothing about it is settled before every member ahead of it is. */
type ComposedStep =
  | {
      readonly kind: 'unmerged'
      readonly member: Member
      readonly pre: string
      readonly merge: Exclude<PreflightStep, { kind: 'merged' }>
    }
  | {
      readonly kind: 'checking'
      readonly member: Member
      /** The reviewed range is exactly `pre..tip`. */
      readonly pre: string
      readonly tip: string
      readonly alsoKernel: readonly string[]
      readonly answer: Promise<TrainKernelReview>
    }

export type Preflight = Made<typeof createPreflight>

export function createPreflight(d: {
  readonly repo: string
  readonly opts: BatchOpts
  /** Read at use: a top-up replaces its `priorities`. */
  readonly rawOpts: RawBatchOpts
  readonly idEnv: Record<string, string>
  readonly say: (line: string) => void
  readonly set: SetRow
  readonly fault: FaultRow
  readonly timing: LandingTiming
  readonly kernelReview: KernelReview
  /** Keeps every pass given here: the landing of the same step needs no second review. */
  readonly reviews: MemberReviews
  readonly revParse: (repo: string, ref: string) => string
  readonly ancestry: (repo: string, a: string, b: string) => boolean | null
  readonly findUnlandedUpstreams: typeof FindUnlandedUpstreams
}) {
  const {
    repo,
    opts,
    rawOpts,
    idEnv,
    say,
    set,
    fault,
    timing,
    kernelReview,
    reviews,
    revParse,
    ancestry,
    findUnlandedUpstreams,
  } = d
  // Superseded-content reverts (stale-revert-guard.mts) and code of an unlanded upstream (unlanded-upstream-guard.mts):
  // blamed before any gate; a git fault never lands nor blames.
  const contentClear =
    <T,>(
      find: (at: {
        repo: string
        base: string
        target: string
        branch: string
        tip: string
      }) => InfraVerdict<readonly T[]>,
      format: (found: T) => string,
    ) =>
    (target: string) =>
    (b: Member): boolean => {
      return foldInfraVerdict(find({ repo, base: opts.base, target, branch: b.name, tip: b.sha }), {
        inconclusive: (f, detail) => {
          fault([b], 'gate', f, detail)
          return false
        },
        conclusive: found => {
          if (!found.length) return true
          const note = found.map(format).join('; ')
          say(`merge-batch: ${b.name} ${short(b.sha)} blocked: ${note}`)
          set(b.name, 'GATE_FAILED', b.sha, note)
          return false
        },
      })
    }
  const staleRevertClear = contentClear(findStaleReverts, formatStaleRevert)
  const upstreamsLanded = contentClear(findUnlandedUpstreams, formatUnlandedUpstream)
  /** Preflight `names` on `base`: the members that may gate, in compose order; every other one gets its row here. */
  async function preflight(names: readonly string[], base: string): Promise<Member[]> {
    const resolved = resolvePending(
      names,
      opts.pins,
      { ref: opts.base, sha: base },
      {
        set,
        fault, // pins: claimed SHAs
        revParse: ref => revParse(repo, ref),
        ancestry: (a, b) => ancestry(repo, a, b),
      },
    )
    return admit(resolved, base, null)
  }
  /** The same for members whose heads are known. `landing`: their tip that was refused; what it lists is kernel here too. */
  async function admit(
    members: readonly Member[],
    base: string,
    landing: string | null,
  ): Promise<Member[]> {
    // Lead (critical / drum) members compose first: a conflicting piggybacked ticket is the one deferred (merge-batch-piggyback.mts).
    const pending = leadsFirst(
        members.filter(staleRevertClear(base)).filter(upstreamsLanded(base)),
        rawOpts,
      ),
      ready: Member[] = []
    if (!pending.length) return ready
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-pre-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(repo, ['worktree', 'add', '--quiet', '--detach', wt, base])
      for (let rest: readonly Member[] = pending; rest.length;)
        rest = await composeAndCheck(wt, base, landing, rest, ready)
    } finally {
      git(repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
    return ready
  }
  /**
   * Merge `members` in order onto HEAD of `wt`, each with its check under way from its merge on, then settle them in that
   * order. The first check that does not pass ends the round: every later member was composed on top of the refused one, so
   * its merge, conflict or answer names nothing yet. Returns those members, to be composed again with `wt` back on the
   * tip before the refused one; passed members are added to `ready`.
   */
  async function composeAndCheck(
    wt: string,
    base: string,
    landing: string | null,
    members: readonly Member[],
    ready: Member[],
  ): Promise<readonly Member[]> {
    const checks = createPreflightChecks(reviews)
    const head = () => git(wt, ['rev-parse', 'HEAD']).out
    try {
      const steps: ComposedStep[] = []
      const ahead = ready.map(m => m.sha)
      for (const member of members) {
        const pre = head()
        const pm = await preflightMergeStep({
          worktree: wt,
          base: pre,
          branch: member,
          depsSource: repo,
          env: idEnv,
          resolve: resolveManifestConflictInChild,
        })
        if (pm.kind !== 'merged') {
          steps.push({ kind: 'unmerged', member, pre, merge: pm })
          continue
        }
        const tip = head()
        const alsoKernel = landing ? kernelOnceLanded(repo, { pre, tip }, landing) : []
        const step = { member, pre, tip, alsoKernel }
        const answer = checks.start({ base, ahead: [...ahead], ...step })
        ahead.push(member.sha)
        steps.push({ kind: 'checking', ...step, answer })
      }
      for (const [i, s] of steps.entries()) {
        if (s.kind === 'unmerged') {
          settleUnmerged(s, base)
          continue
        }
        const review = reviewOutcome(
          await timing.timeAsync(timing.shared, 'preflight_review', () => s.answer),
        )
        if (review.kind === 'pass') {
          ready.push(s.member)
          continue
        }
        await timing.timeAsync(timing.shared, 'preflight_review', () => checks.end())
        git(wt, ['reset', '--hard', '-q', s.pre])
        await settleRefused(wt, base, s, review)
        return members.slice(i + 1)
      }
      return []
    } finally {
      await checks.end()
    }
  }
  function settleUnmerged(s: Extract<ComposedStep, { kind: 'unmerged' }>, base: string): void {
    const { member: b, merge } = s
    switch (merge.kind) {
      case 'fault':
        fault([b], 'preflight_merge', merge.fault, `preflight merge faulted: ${merge.detail}`)
        return
      case 'conflict': {
        const onto = s.pre === base ? `main ${short(base)}` : 'main or an earlier batch branch'
        set(b.name, 'CONFLICT_DEFERRED', b.sha, batchConflictMessage(onto, merge.reason))
        return
      }
      default:
        assertNever(merge)
    }
  }
  /** The row of a member whose check did not pass; `wt` is on `s.pre`, on entry and on return. */
  async function settleRefused(
    wt: string,
    base: string,
    s: Extract<ComposedStep, { kind: 'checking' }>,
    review: Exclude<MergeOutcome, { kind: 'pass' }>,
  ): Promise<void> {
    const b = s.member
    switch (review.kind) {
      case 'infra_fault': // the checker never ran (timeout / spawn / no verdict): re-queue, never blame
        fault(
          [b],
          'preflight_review',
          review.fault,
          `preflight R3-05 review faulted: ${review.detail}`,
        )
        return
      case 'violation': {
        // terminal only if it reproduces solo on `base` (`pre` carries earlier siblings)
        const d = await settlePreflightViolation({
          repo,
          worktree: wt,
          startBase: base,
          pre: s.pre,
          alsoKernel: s.alsoKernel,
          member: b,
          env: idEnv,
          note: review.note,
          kernelReview,
        })
        switch (d.kind) {
          case 'requeue':
            fault([b], 'preflight_review', d.fault, d.note)
            return
          case 'sibling_requeue':
            fault([b], 'preflight_review', 'no_verdict', d.note, { namesHead: false })
            return
          case 'blocked':
            set(b.name, d.status, b.sha, d.note)
            return
          default:
            return assertNever(d)
        }
      }
      default:
        assertNever(review)
    }
  }
  return { preflight, admit }
}
