/**
 * merge-batch step 1 (scripts/merge-batch.mjs): which members may gate on a base. Each is resolved to its pinned head,
 * checked for superseded content and unlanded upstreams, merged in compose order in one throwaway worktree and put
 * through its own R3-05 kernel review. A top-up runs the same preflight for the tickets it joins to a red batch.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { git } from './merge-batch-git.mts'
import { preflightMergeStep } from './merge-batch-git-verdict.mts'
import { leadsFirst } from './merge-batch-piggyback.mts'
import { resolvePending } from './merge-batch-pin.mts'
import { settlePreflightViolation } from './merge-batch-preflight-review.mts'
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
import type { PassedRanges } from './merge-batch-spec-checks.mts'
import { batchConflictMessage } from './merge-conflict-message.mts'
import {
  assertNever,
  foldInfraVerdict,
  type InfraVerdict,
  reviewOutcome,
} from './merge-infra-verdict.mts'
import { resolveManifestConflictInChild } from './merge-train-compose-child.mts'
import { findStaleReverts, formatStaleRevert } from './stale-revert-guard.mts'
import {
  type findUnlandedUpstreams as FindUnlandedUpstreams,
  formatUnlandedUpstream,
} from './unlanded-upstream-guard.mts'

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
  /** Every range whose review passes here is noted: a landing of exactly that range needs no second one. */
  readonly passed: PassedRanges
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
    passed,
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
    // Lead (critical / drum) members compose first: a conflicting piggybacked ticket is the one deferred (merge-batch-piggyback.mts).
    const pending = leadsFirst(
        resolved.filter(staleRevertClear(base)).filter(upstreamsLanded(base)),
        rawOpts,
      ),
      ready: Member[] = []
    if (!pending.length) return ready
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-pre-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(repo, ['worktree', 'add', '--quiet', '--detach', wt, base])
      for (const b of pending) {
        const pre = git(wt, ['rev-parse', 'HEAD']).out
        const pm = await preflightMergeStep({
          worktree: wt,
          base: pre,
          branch: b,
          depsSource: repo,
          env: idEnv,
          resolve: resolveManifestConflictInChild,
        })
        if (pm.kind === 'fault') {
          fault([b], 'preflight_merge', pm.fault, `preflight merge faulted: ${pm.detail}`)
          continue
        }
        if (pm.kind === 'conflict') {
          const onto = pre === base ? `main ${short(base)}` : 'main or an earlier batch branch'
          set(b.name, 'CONFLICT_DEFERRED', b.sha, batchConflictMessage(onto, pm.reason))
          continue
        }
        const review = reviewOutcome(
          await timing.timeAsync(timing.shared, 'preflight_review', () =>
            kernelReview({ repo, worktree: wt, base: pre, branch: b.name, stop: null }),
          ),
        )
        if (review.kind !== 'pass') {
          git(wt, ['reset', '--hard', '-q', pre])
          switch (review.kind) {
            case 'infra_fault': // the checker never ran (timeout / spawn / no verdict): re-queue, never blame
              fault(
                [b],
                'preflight_review',
                review.fault,
                `preflight R3-05 review faulted: ${review.detail}`,
              )
              continue
            case 'violation': {
              // terminal only if it reproduces solo on `base` (`pre` carries earlier siblings)
              const d = await settlePreflightViolation({
                repo,
                worktree: wt,
                startBase: base,
                pre,
                member: b,
                env: idEnv,
                note: review.note,
                kernelReview,
              })
              switch (d.kind) {
                case 'requeue':
                  fault([b], 'preflight_review', d.fault, d.note)
                  break
                case 'sibling_requeue':
                  fault([b], 'preflight_review', 'no_verdict', d.note, { namesHead: false })
                  break
                case 'blocked':
                  set(b.name, d.status, b.sha, d.note)
                  break
                default:
                  assertNever(d)
              }
              continue
            }
            default:
              assertNever(review)
          }
        }
        passed.add(pre, git(wt, ['rev-parse', 'HEAD']).out)
        ready.push(b)
      }
    } finally {
      git(repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
    return ready
  }
  return preflight
}
