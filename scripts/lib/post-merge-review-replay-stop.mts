/**
 * Repeat-signature stop of the post-merge review auto-replay (QA 87a1d9a08 item 3; the review twin of the P0 retry
 * rule in post-merge-p0-retry-schedule.mts). Derived from the ledger alone, so auto-replay, `check-post-merge-review
 * --list-open` and `merge-queue-daemon --status` agree without a second state file:
 *
 *   attempt    every `review_started` of a review id after its first (the landing) is a replay attempt
 *              (auto-replay or `--replay-errors` claim); its `review_error` outcome carries its failure signature
 *              `<errorClass>: <reason>` (`replaySignature`)
 *   outage     a typed reviewer outage error (`isReviewerOutageError`: the auto-replay outage window / probe) spends
 *              nothing: it neither counts nor breaks the run
 *   reset      a `review_done` / `review_skipped` outcome clears the run
 *   stop       the run's last two replay errors share one signature: automatic replay stops for that range. The
 *              auto-replay pass that first sees it ledgers ONE `review_replay_stopped { signature, errorAt }` row and
 *              prints ONE `POST_MERGE_REVIEW_REPLAY_STOPPED` line. The range stays a blocking review error until an
 *              owner fixes the cause and runs `--replay-errors`; a manual replay ending with a different signature
 *              breaks the repeat, so auto-replay resumes.
 * No count cap: a range whose failure changes every attempt keeps replaying.
 */
import type { LedgerRecord, ReviewErrorRecord } from './post-merge-review-ledger.mts'
import { REVIEWER_OUTAGE_REASON } from './review-proxy-outage.mts'

/** The one terminal row of a repeat-signature stop (ledgered once per stopped error). */
export interface ReviewReplayStoppedRecord {
  kind: 'review_replay_stopped'
  reviewId: string
  /** The failure signature two consecutive replay attempts shared. */
  signature: string
  /** ts of the replay error that repeated it (a later repeat is a new stop). */
  errorAt: string
  ts: string
}

/** A review id whose automatic replay stopped on a repeated failure signature. */
export interface ReplayStop {
  readonly reviewId: string
  readonly signature: string
  readonly errorAt: string
  /** A `review_replay_stopped` row for this exact repeat is already ledgered. */
  readonly ledgered: boolean
}

/** A `review_error` typed as a reviewer outage by post-merge-review.mts `classifyReviewError`. */
export const isReviewerOutageError = (r: ReviewErrorRecord): boolean =>
  r.errorClass === 'transport_failed' && r.reason.includes(`${REVIEWER_OUTAGE_REASON}:`)

export const replaySignature = (r: ReviewErrorRecord): string => `${r.errorClass}: ${r.reason}`

interface Run {
  starts: number
  signatures: string[]
  errorAt: string
  ledgeredAt: Set<string>
}

/** Every review id whose last two counted replay errors repeat one signature (module doc), keyed by review id. */
export function replayStops(records: readonly LedgerRecord[]): Map<string, ReplayStop> {
  const runs = new Map<string, Run>()
  const runOf = (id: string): Run => {
    let run = runs.get(id)
    if (!run)
      runs.set(id, (run = { starts: 0, signatures: [], errorAt: '', ledgeredAt: new Set() }))
    return run
  }
  for (const r of records) {
    if (r.kind === 'review_started') runOf(r.reviewId).starts += 1
    else if (r.kind === 'review_done' || r.kind === 'review_skipped')
      runOf(r.reviewId).signatures = []
    else if (r.kind === 'review_replay_stopped') runOf(r.reviewId).ledgeredAt.add(r.errorAt)
    else if (r.kind === 'review_error' && !isReviewerOutageError(r)) {
      const run = runOf(r.reviewId)
      if (run.starts < 2) continue
      run.signatures.push(replaySignature(r))
      run.errorAt = r.ts
    }
  }
  const out = new Map<string, ReplayStop>()
  for (const [reviewId, run] of runs) {
    const [prev, last] = run.signatures.slice(-2)
    if (last === undefined || prev !== last) continue
    const ledgered = run.ledgeredAt.has(run.errorAt)
    out.set(reviewId, { reviewId, signature: last, errorAt: run.errorAt, ledgered })
  }
  return out
}

/** The one `POST_MERGE_REVIEW_REPLAY_STOPPED` line (auto-replay) and the `--list-open` / `--status` suffix. */
export const replayStopNote = (s: ReplayStop): string =>
  `auto_replay=stopped needs_owner repeat_signature=${JSON.stringify(s.signature)} at=${s.errorAt} ` +
  `(fix the cause, then: node scripts/check-post-merge-review.mts --replay-errors)`
