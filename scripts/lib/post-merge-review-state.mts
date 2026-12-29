/**
 * The one post-merge review state machine (`<state>/post-merge-reviews.jsonl`). Every reader of a review's state —
 * the review child's done / skip / error writes, the orphan
 * scan (post-merge-review-ledger.mts `findOrphanedReviews`), `foldLedger().reviews`, `reviewBlindness` and
 * check-post-merge-review.mts — goes through `foldReviewStates`, so no two paths can disagree on one review id.
 *
 * Per review id, its latest attempt:
 *
 *   started  ──review_done──────────────▶ settled(approved | rejected)
 *      │     ──review_skipped────────────▶ skipped        (only a started attempt: a skip-only id is coverage)
 *      │     ──review_error──────────────▶ errored
 *      │     ──review_error{orphaned}────▶ orphaned
 *   errored | orphaned ──review_skipped{closed_on_main}──▶ skipped   (old kernel rows: closed by another branch)
 *   any ──review_started─────────────────▶ started        (a new attempt in flight: never re-dispatched meanwhile)
 *
 * `review_started` always opens a new attempt, whatever the previous outcome: an in-flight id blocks re-dispatch of
 * that id whatever range a later (fast-forward) landing computes.
 * Pure and dependency-free (type imports only): the ledger module folds through it, and the one serialized
 * terminal writer lives in post-merge-review-writer.mts.
 */
import type {
  LedgerRecord,
  ReviewErrorClass,
  ReviewSkipReason,
} from './post-merge-review-ledger.mts'

export interface ReviewRange {
  readonly reviewId: string
  readonly base: string
  readonly head: string
  readonly landed: readonly string[]
}
/** `review_done` verdicts that approve the range (8-Rule `PASS`, R3-05 `R305_APPROVED`); every other verdict rejects. */
const APPROVING_VERDICTS: ReadonlySet<string> = new Set(['PASS', 'R305_APPROVED'])
export type ReviewVerdictClass = 'approved' | 'rejected'

interface AttemptCore {
  readonly range: ReviewRange
  /** ts of this attempt's `review_started` (null: an outcome ledgered without a start). */
  readonly startedAt: string | null
}
export type ReviewAttempt =
  | (AttemptCore & {
      readonly kind: 'started'
      readonly startedAt: string
      /** The review driver's own kill backstop at spawn time (the orphan scan's bound). */
      readonly backstopSec: number
    })
  | (AttemptCore & {
      readonly kind: 'settled'
      readonly verdict: ReviewVerdictClass
      readonly rawVerdict: string
      readonly outcomeAt: string
      readonly tier: string | null
    })
  | (AttemptCore & {
      readonly kind: 'skipped'
      readonly reason: ReviewSkipReason
      readonly outcomeAt: string
    })
  | (AttemptCore & {
      readonly kind: 'errored'
      readonly reason: string
      readonly errorClass: Exclude<ReviewErrorClass, 'review_orphaned'>
      readonly outcomeAt: string
      readonly tier: string | null
    })
  | (AttemptCore & {
      readonly kind: 'orphaned'
      readonly reason: string
      readonly outcomeAt: string
      readonly tier: string | null
    })

export interface ReviewState {
  readonly reviewId: string
  readonly attempt: ReviewAttempt
  /** ts of the id's first `review_started` (its landing); null when it never started. */
  readonly firstStartedAt: string | null
}

const rangeOf = (r: ReviewRange): ReviewRange => ({
  reviewId: r.reviewId,
  base: r.base,
  head: r.head,
  landed: r.landed,
})

/** The pure fold: every review id's latest attempt (ledger order). */
export function foldReviewStates(records: readonly LedgerRecord[]): Map<string, ReviewState> {
  const out = new Map<string, ReviewState>()
  for (const r of records) {
    if (
      r.kind !== 'review_started' &&
      r.kind !== 'review_done' &&
      r.kind !== 'review_error' &&
      r.kind !== 'review_skipped'
    )
      continue
    const cur = out.get(r.reviewId)
    const range = rangeOf(r)
    const startedAt = cur?.attempt.startedAt ?? null
    let attempt: ReviewAttempt
    if (r.kind === 'review_started')
      attempt = {
        kind: 'started',
        range,
        startedAt: r.ts,
        backstopSec: r.backstopSec,
      }
    else if (r.kind === 'review_skipped') {
      // A skip ends only an attempt in flight; a skip-only id (merge-batch intentional skip) is coverage, no review.
      // `closed_on_main` (old kernel rows) also ends an attempt that errored.
      const ends: readonly ReviewAttempt['kind'][] =
        r.reason === 'closed_on_main' ? ['started', 'errored', 'orphaned'] : ['started']
      if (!cur || !ends.includes(cur.attempt.kind)) continue
      attempt = { kind: 'skipped', range, startedAt, reason: r.reason, outcomeAt: r.ts }
    } else if (r.kind === 'review_done') {
      const verdict = APPROVING_VERDICTS.has(r.verdict) ? 'approved' : 'rejected'
      const tier = r.tier ?? null
      attempt = {
        kind: 'settled',
        range,
        startedAt,
        verdict,
        rawVerdict: r.verdict,
        outcomeAt: r.ts,
        tier,
      }
    } else if (r.errorClass === 'review_orphaned')
      attempt = {
        kind: 'orphaned',
        range,
        startedAt,
        reason: r.reason,
        outcomeAt: r.ts,
        tier: r.tier ?? null,
      }
    else
      attempt = {
        kind: 'errored',
        range,
        startedAt,
        reason: r.reason,
        errorClass: r.errorClass,
        outcomeAt: r.ts,
        tier: r.tier ?? null,
      }
    out.set(r.reviewId, {
      reviewId: r.reviewId,
      attempt,
      firstStartedAt: cur?.firstStartedAt ?? (r.kind === 'review_started' ? r.ts : null),
    })
  }
  return out
}
