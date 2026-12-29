/**
 * Settles errored kernel post-reviews that main already closed. An approved closer can miss the train (a refused
 * enqueue, a replay conflict) and land later by another branch. The backlog scan then reports the id closed (a landed
 * `Closes-post-review:` + `Reviewed-by:` + rejecting FP case), so no landing dispatches it again, yet its latest ledger
 * attempt stays `errored`: it blocks release cuts (`check-post-merge-review.mts --fail-on-open`) and every replay
 * reviews it anew only to conflict with its own landed case. One `review_skipped { reason: closed_on_main }` ends it.
 */
import type { PostReviewEntry } from './kernel-post-review-scan.ts'
import { ledgerReviewId } from './kernel-post-merge-review-child-argv.mts'
import { type LedgerRecord, readLedger } from './post-merge-review-ledger.mts'
import { type ReviewState, foldReviewStates } from './post-merge-review-state.mts'
import { commitTerminalRows } from './post-merge-review-writer.mts'

type ScanEntry = Pick<PostReviewEntry, 'reviewId'>

/** The errored / orphaned reviews whose every obligation the scan reports closed. */
export function reviewsClosedOnMain(
  states: ReadonlyMap<string, ReviewState>,
  scan: { readonly open: readonly ScanEntry[]; readonly closed: readonly ScanEntry[] },
): ReviewState[] {
  const open = new Set(scan.open.map(e => e.reviewId))
  const closed = new Set(scan.closed.map(e => e.reviewId).filter(id => !open.has(id)))
  return [...closed].flatMap(id => {
    const state = states.get(ledgerReviewId(id))
    const kind = state?.attempt.kind
    return state && (kind === 'errored' || kind === 'orphaned') ? [state] : []
  })
}

/** Ledger the `closed_on_main` end of each such review; returns the settled ledger review ids. */
export function settleReviewsClosedOnMain(
  ledger: string,
  scan: Parameters<typeof reviewsClosedOnMain>[1],
  say: (line: string) => void,
): string[] {
  const tag = '[kernel-post-merge-review] R305_POST_MERGE_CLOSED_ON_MAIN'
  return reviewsClosedOnMain(foldReviewStates(readLedger(ledger).records), scan).flatMap(s => {
    const { range, startedAt } = s.attempt
    const row: LedgerRecord = {
      ...{ kind: 'review_skipped', ...range, landed: [...range.landed] },
      ...{ reason: 'closed_on_main', ts: new Date().toISOString() },
    }
    const log = { say, tag: `${tag}_DROPPED`, what: 'closed on main' }
    if (!commitTerminalRows(ledger, { reviewId: s.reviewId, startedAt }, [row], log)) return []
    say(`${tag} id=${s.reviewId} (its closer landed; the errored attempt is over)`)
    return [s.reviewId]
  })
}
