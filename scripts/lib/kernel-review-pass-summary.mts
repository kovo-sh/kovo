/**
 * PASS summary line of an accepted review for `scripts/check-kernel-review.ts`.
 * A pure string builder: the caller owns every verdict decision.
 */

export interface AcceptedReviewPassInput {
  readonly sourceLabel: string
  readonly kernelFileCount: number
  readonly reviewerModelId: string
  readonly reviewerFamily: string
  readonly sameFamilyReview: boolean
  readonly caseNote: string
  readonly durationMs: number
}

export function acceptedReviewPassLine(r: AcceptedReviewPassInput): string {
  const family = `${r.reviewerFamily}${r.sameFamilyReview ? ', same-family fresh session' : ''}`
  return (
    `check-kernel-review [${r.sourceLabel}]: PASS (${r.kernelFileCount} kernel file(s) reviewed by ${r.reviewerModelId} ` +
    `[${family}], rejecting negative-control case=${r.caseNote}; ${r.durationMs}ms)`
  )
}
