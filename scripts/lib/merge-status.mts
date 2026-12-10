/** Wire statuses emitted by merge-stream.sh and merge-batch.mjs. */
export const MERGE_STATUS = Object.freeze({
  BASE_MOVED: 'BASE_MOVED',
  BLOCKED_KERNEL_REVIEW: 'BLOCKED_KERNEL_REVIEW',
  BLOCKED_OPUS_REVIEW: 'BLOCKED_OPUS_REVIEW',
  BLOCKED_RED_MAIN: 'BLOCKED_RED_MAIN',
  CONFLICT: 'CONFLICT',
  CONFLICT_DEFERRED: 'CONFLICT_DEFERRED',
  FAIL: 'FAIL',
  FF_FAILED: 'FF_FAILED',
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
  /** Merge-train ticket still queued / in flight at the dispatcher's wait deadline: not landed. */
  STILL_QUEUED: 'STILL_QUEUED',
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
  S.FF_FAILED,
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
export const RETRY_STATUSES: readonly MergeStatus[] = Object.freeze([
  S.CONFLICT_DEFERRED,
  S.BASE_MOVED,
  S.GATE_UNAVAILABLE,
  S.UNRESOLVED,
])
/** These outcomes do not spend a queued branch's retry attempt (MAIN_RED: the gate's failing tests fail on base too). */
export const NEUTRAL_STATUSES: readonly MergeStatus[] = Object.freeze([
  S.BLOCKED_RED_MAIN,
  S.LOCKED_RED,
  S.MAIN_RED,
  S.LOCK_TIMEOUT,
  S.WOULD_MERGE,
  S.PASS_DRY_RUN,
])
