/**
 * PASS summary lines for `scripts/check-kernel-review.ts` (optimistic post-merge and accepted-review outcomes).
 * Pure string builders: the caller owns every verdict decision.
 */

export interface OptimisticPassInput {
  readonly sourceLabel: string
  readonly kernelFileCount: number
  readonly postReviewPending: readonly string[]
}

export function optimisticPostMergePassLine(r: OptimisticPassInput): string {
  return [
    `check-kernel-review [${r.sourceLabel}]: PASS — OPTIMISTIC POST-MERGE REVIEW (${r.kernelFileCount} kernel file(s);`,
    `postReviewPending: [${r.postReviewPending.join(', ')}]). REQUIRED next: async independent kernel-review hardening`,
    '(scripts/kernel-redblue-loop.mjs) landing "Closes-post-review: <review-id>" + concrete "Reviewed-by: <model-id> <case-id>"',
    '+ a rejecting FP corpus pin within 24h; "check-kernel-review.ts --fail-on-pending" blocks every default-ON flip and',
    'release cut until then.',
  ].join(' ')
}

export interface AcceptedReviewPassInput {
  readonly sourceLabel: string
  readonly kernelFileCount: number
  readonly reviewerModelId: string
  readonly reviewerFamily: string
  readonly sameFamilyReview: boolean
  readonly caseNote: string
  readonly pendingNote: string
  readonly durationMs: number
}

export function acceptedReviewPassLine(r: AcceptedReviewPassInput): string {
  const family = `${r.reviewerFamily}${r.sameFamilyReview ? ', same-family fresh session' : ''}`
  return (
    `check-kernel-review [${r.sourceLabel}]: PASS (${r.kernelFileCount} kernel file(s) reviewed by ${r.reviewerModelId} ` +
    `[${family}], rejecting negative-control case=${r.caseNote}${r.pendingNote}; ${r.durationMs}ms)`
  )
}
