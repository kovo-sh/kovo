/** Wire statuses emitted by merge-stream.sh and merge-batch.mjs. */
export const MERGE_STATUS = Object.freeze({
  BASE_MOVED: 'BASE_MOVED',
  BLOCKED_KERNEL_REVIEW: 'BLOCKED_KERNEL_REVIEW',
  BLOCKED_OPUS_REVIEW: 'BLOCKED_OPUS_REVIEW',
  BLOCKED_RED_MAIN: 'BLOCKED_RED_MAIN',
  CONFLICT: 'CONFLICT',
  /** Conflicts only with a branch of its own batch: it merges onto main as it is (merge-train-sibling-rebase.mts). */
  CONFLICT_BATCH_MATE: 'CONFLICT_BATCH_MATE',
  CONFLICT_DEFERRED: 'CONFLICT_DEFERRED',
  FAIL: 'FAIL',
  FF_FAILED: 'FF_FAILED',
  /** Its group failed and named nobody: back in the queue, where this head gates alone (merge-batch-settle-red.mts). */
  GATE_ALONE: 'GATE_ALONE',
  GATE_FAILED: 'GATE_FAILED',
  GATE_UNAVAILABLE: 'GATE_UNAVAILABLE',
  KERNEL_REVIEW_FAILED: 'KERNEL_REVIEW_FAILED',
  LOCK_TIMEOUT: 'LOCK_TIMEOUT',
  LOCKED_RED: 'LOCKED_RED',
  MAIN_RED: 'MAIN_RED',
  MERGED: 'MERGED',
  MISSING: 'MISSING',
  NOOP: 'NOOP',
  PASS: 'PASS',
  PASS_DRY_RUN: 'PASS_DRY_RUN',
  /** merge-stream.sh: the commits to push hold private content; the base did not move. */
  PRIVATE_CONTENT: 'PRIVATE_CONTENT',
  /** merge-stream.sh: whether they do could not be checked; the base did not move and no branch was judged. */
  PRIVATE_UNCHECKED: 'PRIVATE_UNCHECKED',
  /** Queued ticket whose merge onto the new base fails a cheap static check (merge-train-queued-recheck.mts). */
  STATIC_COLLISION: 'STATIC_COLLISION',
  /** Merge-train ticket still queued / in flight at the dispatcher's wait deadline: not landed. */
  STILL_QUEUED: 'STILL_QUEUED',
  /** Merge-train ticket retired unlanded (operator drop, re-slice retirement): not landed, never auto-repaired. */
  DROPPED: 'DROPPED',
  TRAIN_ABORTED: 'TRAIN_ABORTED',
  TRAIN_FAILED: 'TRAIN_FAILED',
  TRAIN_PARTIAL: 'TRAIN_PARTIAL',
  TRAIN_PASS: 'TRAIN_PASS',
  TRAIN_PASS_DRY_RUN: 'TRAIN_PASS_DRY_RUN',
  UNRESOLVED: 'UNRESOLVED',
  WOULD_MERGE: 'WOULD_MERGE',
} as const)

export type MergeStatus = (typeof MERGE_STATUS)[keyof typeof MERGE_STATUS]

export function isMergeStatus(value: unknown): value is MergeStatus {
  return typeof value === 'string' && Object.hasOwn(MERGE_STATUS, value)
}

const S = MERGE_STATUS
export const BATCH_STATUSES: readonly MergeStatus[] = Object.freeze([
  S.BASE_MOVED,
  S.BLOCKED_KERNEL_REVIEW,
  S.BLOCKED_OPUS_REVIEW,
  S.BLOCKED_RED_MAIN,
  S.CONFLICT_DEFERRED,
  /** A claimed ticket dropped / superseded mid-gate: never published (merge-batch PUBLISH_SKIPPED_DROPPED). */
  S.DROPPED,
  S.FF_FAILED,
  S.GATE_ALONE,
  S.GATE_FAILED,
  S.GATE_UNAVAILABLE,
  S.MAIN_RED,
  S.MERGED,
  S.MISSING,
  S.NOOP,
  S.UNRESOLVED,
  S.WOULD_MERGE,
])
export const LANDED_STATUSES: readonly MergeStatus[] = Object.freeze([S.MERGED, S.NOOP, S.PASS])
export const BOUNCE_STATUSES: readonly MergeStatus[] = Object.freeze([
  S.GATE_FAILED,
  S.BASE_MOVED,
  S.CONFLICT,
  S.KERNEL_REVIEW_FAILED,
  S.LOCK_TIMEOUT,
])
/** Queue re-queue outcomes, bounded by MAX_ATTEMPTS (FF_FAILED: the gate passed but the landing lost a ref race). */
export const RETRY_STATUSES: readonly MergeStatus[] = Object.freeze([
  S.CONFLICT_DEFERRED,
  S.BASE_MOVED,
  S.FF_FAILED,
  S.GATE_UNAVAILABLE,
  S.UNRESOLVED,
])
/** Queue outcomes that do not spend a ticket's retry attempt (MAIN_RED: the gate's failing tests fail on base too).
 *  Only merge-batch verdicts (BATCH_STATUSES) reach the queue's settlement, plus the sibling rebase's own
 *  CONFLICT_BATCH_MATE: the mate's landing or failure decides it, so it never spends the budget.
 *  GATE_ALONE: nothing was decided on the ticket, and its next gate is its own. */
export const NEUTRAL_STATUSES: readonly MergeStatus[] = Object.freeze([
  S.BLOCKED_RED_MAIN,
  S.CONFLICT_BATCH_MATE,
  S.GATE_ALONE,
  S.MAIN_RED,
  S.WOULD_MERGE,
])

/** Ticket statuses a human / decision lane parks on purpose (operator drop, re-slice retirement, held decision). */
export const OPERATOR_PARKED_STATUSES: readonly string[] = Object.freeze([
  S.DROPPED,
  'HELD_DECISION',
])
/** Statuses that park a branch at ANY head: operator-parked ones plus verdicts that wait on an out-of-band lane. */
const PARKED_STATUSES: readonly string[] = Object.freeze([
  ...OPERATOR_PARKED_STATUSES,
  S.CONFLICT_DEFERRED,
  S.BLOCKED_KERNEL_REVIEW,
])
/** Queue states a parked status settles in: `failed` (a merge-batch verdict) and `superseded` (every drop path:
 *  operator drop, re-slice retirement, a ticket dropped mid-gate). */
const PARKED_STATES: readonly string[] = Object.freeze(['failed', 'superseded'])

/** THE parked-ticket predicate (state AND status): a parked ticket waits on an operator or an out-of-band lane. */
export function isParkedTicket(t: {
  readonly state?: unknown
  readonly status?: unknown
}): boolean {
  return PARKED_STATES.includes(String(t.state)) && PARKED_STATUSES.includes(String(t.status))
}
