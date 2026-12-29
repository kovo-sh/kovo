/**
 * The retired `--sync-kernel-review` opt-in (KERNEL-REVIEW-FIRST a). Every kernel review now runs before landing, so there
 * is nothing left to ask for: the flags and the DAG job keys are read and dropped. They stay accepted only because the
 * post-merge P0 dispatcher and queued manifests still pass them; delete this module once nothing does.
 */
export const RETIRED_SYNC_REVIEW_FLAGS = {
  on: '--sync-kernel-review',
  reason: '--sync-kernel-review-reason',
} as const
export const RETIRED_SYNC_REVIEW_KEYS = ['syncKernelReview', 'syncKernelReviewReason'] as const
