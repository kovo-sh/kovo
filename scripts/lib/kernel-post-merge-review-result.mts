/**
 * The classified outcome of ONE async post-merge R3-05 kernel review attempt (kernel-post-merge-review.mts
 * `reviewOnce`), and who reached its verdict. A verdict the host reached alone (the pool property fuzz red at the
 * landed commit, before any reviewer session started) proves nothing about reviewer auth or a reviewer tier's
 * outage: only a `reviewer` verdict may touch post-merge-review-health.json or kernel-review-route.json.
 */
import type { ReviewErrorClass } from './post-merge-review-ledger.mts'
import type { RedblueFinding } from './post-merge-review-redblue-log.mts'

export type ErrorClass = Exclude<ReviewErrorClass, 'review_orphaned'>
/** Who reached a verdict: a reviewer session that started at `startedAt` (epoch ms), or the host alone. */
export type VerdictSource =
  | { readonly kind: 'reviewer'; readonly startedAt: number }
  | { readonly kind: 'host' }
export type ReviewResult =
  | { readonly kind: 'approved'; readonly branch: string; readonly source: VerdictSource }
  | {
      readonly kind: 'rejected'
      /** P0 findings the host repro gate did not mark unverified (redblue-log `settleLoopVerdict`). */
      readonly blocking: readonly RedblueFinding[]
      readonly advisories: readonly RedblueFinding[]
      readonly source: VerdictSource
    }
  /** Final-round P1-only verdict: settled once, P1 backlog, no fix-forward (redblue-log `settleLoopVerdict`). */
  | {
      readonly kind: 'advisory'
      readonly advisories: readonly RedblueFinding[]
      readonly source: VerdictSource
    }
  | {
      readonly kind: 'error'
      readonly reason: string
      readonly errorClass: ErrorClass
      /** This attempt's independent approval-gate failures (redblue `approval_gates`), for the next attempt. */
      readonly gateFailures: readonly string[]
    }
/** A verdict a reviewer session reached (the only kind that records auth health and the route's session end). */
export type ReviewerVerdict = Exclude<ReviewResult, { kind: 'error' }> & {
  readonly source: { readonly kind: 'reviewer' }
}

/**
 * The host's own rejection: a property fuzz case red at landed commit `head` on pool node `where` is a host-attested
 * FP regression (blocking, never downgraded), reached before any reviewer session.
 */
export function hostFuzzRejection(o: {
  readonly suite: string
  readonly head: string
  readonly where: string
  readonly cases: readonly string[]
}): ReviewResult {
  const summary = `kernel FP property fuzzer is red at landed commit ${o.head.slice(0, 12)} on ${o.where}: ${o.cases.join('; ')}`
  const finding: RedblueFinding = {
    ...{ index: 1, file: o.suite, line: null, invariant: null, probeClass: null, summary },
    ...{ reproTest: o.suite, classification: 'blocking_fp_regression', severity: 'P0' },
    provenance: {
      kind: 'repro_verified',
      reproPath: o.suite,
      detail: `host pool fuzz red on ${o.where}`,
    },
  }
  return { kind: 'rejected', blocking: [finding], advisories: [], source: { kind: 'host' } }
}
