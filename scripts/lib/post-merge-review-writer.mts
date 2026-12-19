/**
 * The one serialized terminal writer of a post-merge review attempt (settle, skip, error, orphan mark; the state
 * machine is post-merge-review-state.mts): the read-fold-decide-append runs under `<ledger>.writer-<reviewId>.lock`, so a
 * concurrent settle and skip of one attempt land exactly one terminal row, and two attempts never both settle one
 * range.
 */
import { statSync } from 'node:fs'
import { withFileLockSync } from './file-lock.mts'
import {
  type LedgerRecord,
  type ReviewErrorRecord,
  appendLedger,
  findOrphanedReviews,
  ledgerPath,
  readLedger,
  reviewLogPath,
} from './post-merge-review-ledger.mts'
import {
  type ReviewAttempt,
  type ReviewState,
  foldReviewStates,
} from './post-merge-review-state.mts'

/**
 * The per-review-id writer lock (`commitTerminal`). A dead holder is reclaimed at once (pid liveness); a live one
 * holds it across one decision (an approval's merge-train enqueue at most), so a waiter outlasts one stale window.
 */
const WRITER_LOCK_OPTS = {
  staleMs: 120_000,
  timeoutMs: 150_000,
  retryMs: 10,
  label: 'post-merge-review-writer',
  busyCode: 'POST_MERGE_REVIEW_WRITER_BUSY',
} as const

export type TerminalCommit<T> =
  | { readonly kind: 'committed'; readonly value: T }
  /** The attempt already holds a settled / skipped terminal row (another writer won): nothing appended. */
  | { readonly kind: 'already_terminal'; readonly attempt: ReviewAttempt }
  /** A newer attempt (another `review_started` ts) owns the id: a late child of an orphaned one appends nothing. */
  | { readonly kind: 'superseded'; readonly attempt: ReviewAttempt }

/** The one log phrase of a commit that appended nothing. */
export function uncommittedNote(
  c: Exclude<TerminalCommit<unknown>, { kind: 'committed' }>,
): string {
  switch (c.kind) {
    case 'already_terminal':
      return `attempt already ${c.attempt.kind}`
    case 'superseded':
      return `attempt superseded by the one started ${c.attempt.startedAt ?? '-'} (${c.attempt.kind})`
    default: {
      const never: never = c
      throw new Error(`unknown terminal commit ${JSON.stringify(never)}`)
    }
  }
}

/**
 * The one serialized terminal writer of an attempt (`startedAt` = its `review_started` ts, null when it was never
 * started): under `<ledger>.writer-<reviewId>.lock`, fold the ledger, and unless that attempt already holds a settled / skipped
 * row, let `decide` pick the rows (appended in ONE O_APPEND write) and a value. An errored / orphaned attempt still
 * takes its own real outcome (a verdict supersedes an orphan mark) until a newer attempt starts: a started attempt's
 * writer appends only while the id's latest attempt is still its own (`superseded` otherwise).
 */
export function commitTerminal<T>(
  ledger: string,
  attempt: AttemptRef,
  decide: (
    state: ReviewState | undefined,
    records: readonly LedgerRecord[],
  ) => { rows: readonly LedgerRecord[]; value: T },
): TerminalCommit<T> {
  return withFileLockSync(
    `${ledger}.writer-${attempt.reviewId}`,
    () => {
      const { records } = readLedger(ledger)
      const state = foldReviewStates(records).get(attempt.reviewId)
      const a = state?.attempt
      if (a && attempt.startedAt !== null && a.startedAt !== attempt.startedAt)
        return { kind: 'superseded', attempt: a }
      if (a && (a.kind === 'settled' || a.kind === 'skipped') && a.startedAt === attempt.startedAt)
        return { kind: 'already_terminal', attempt: a }
      const { rows, value } = decide(state, records)
      appendLedger(ledger, rows)
      return { kind: 'committed', value }
    },
    WRITER_LOCK_OPTS,
  )
}

/** The attempt a terminal row belongs to: its `review_started` ts (null: never started, e.g. a manual run). */
export interface AttemptRef {
  readonly reviewId: string
  readonly startedAt: string | null
}

/**
 * The attempt a review child owns: the id's latest attempt when the child starts is its launcher's `review_started`
 * row. With no start in flight (a manual run) it owns none (`startedAt` null) and its outcome always lands.
 */
export function childAttempt(ledger: string, reviewId: string): AttemptRef {
  const a = foldReviewStates(readLedger(ledger).records).get(reviewId)?.attempt
  return { reviewId, startedAt: a?.kind === 'started' ? a.startedAt : null }
}

/**
 * Commit `rows` as `attempt`'s terminal outcome (`commitTerminal`, every row in one append). When nothing is appended
 * (a newer attempt owns the id, or this one already settled) it logs one `<tag> id=<id> <why>: <what>` line and
 * returns false.
 */
export function commitTerminalRows(
  ledger: string,
  attempt: AttemptRef,
  rows: readonly LedgerRecord[],
  log: { readonly say: (line: string) => void; readonly tag: string; readonly what: string },
): boolean {
  const c = commitTerminal(ledger, attempt, () => ({ rows, value: null }))
  if (c.kind === 'committed') return true
  log.say(`${log.tag} id=${attempt.reviewId} ${uncommittedNote(c)}: ${log.what}`)
  return false
}

/**
 * Every ledger reader's entry point (`--status`, `--replay-errors`, auto-replay): read the ledger, mark each newly
 * orphaned start `review_orphaned` (findOrphanedReviews) through `commitTerminal` as that started attempt's outcome,
 * and return the records including those rows. The mark lands only while the attempt is still `started` under the
 * writer lock: an outcome (or a newer start) committed after the unlocked scan keeps the id, and a concurrent scan's
 * mark is not doubled.
 */
export function recordOrphanedReviews(
  stateDir: string,
  nowMs: number,
): { records: LedgerRecord[]; malformed: number; orphaned: ReviewErrorRecord[] } {
  const file = ledgerPath(stateDir)
  const read = readLedger(file)
  const candidates = findOrphanedReviews(
    read.records,
    nowMs,
    id => statSync(reviewLogPath(stateDir, id), { throwIfNoEntry: false })?.mtimeMs ?? null,
  )
  if (candidates.length === 0) return { ...read, orphaned: [] }
  const states = foldReviewStates(read.records)
  const orphaned = candidates.filter(mark => {
    const startedAt = states.get(mark.reviewId)?.attempt.startedAt
    if (!startedAt) throw new Error(`orphan scan: ${mark.reviewId} has no started attempt`)
    const c = commitTerminal(file, { reviewId: mark.reviewId, startedAt }, state => {
      const fresh = state?.attempt.kind === 'started'
      return { rows: fresh ? [mark] : [], value: fresh }
    })
    return c.kind === 'committed' && c.value
  })
  return { ...readLedger(file), orphaned }
}
