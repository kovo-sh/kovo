/**
 * A review step the HOST could not run: a thrown sandbox, provider, store or spent-budget error. It is no answer of the
 * model, so it types as neither an attorney outcome nor a span-claim finding, and neither tier mint accepts it: the review
 * pass settles its case `faulted.lead_fault`, never as an abstain.
 */
export type HostReviewFault = {
  readonly kind: 'host_fault'
  /** The step that threw: the attorney's conversation, or the span-claim check of its conviction. */
  readonly stage: 'attorney' | 'span_claim'
  readonly detail: string
}

/**
 * The pass's wall ended a review step before it could answer. It is no fault of the host and no answer of the model: the
 * case settles `unsettled.wall_exhausted`.
 */
export type ReviewWallEnd = { readonly kind: 'wall_exhausted' }
export const REVIEW_WALL_END: ReviewWallEnd = Object.freeze({ kind: 'wall_exhausted' })

/** What is left of the run's budget cannot pay for the step: the case settles `unsettled.not_paid`. */
export type ReviewUnpaidEnd = { readonly kind: 'not_paid' }
export const REVIEW_UNPAID_END: ReviewUnpaidEnd = Object.freeze({ kind: 'not_paid' })

/** A limit of the pass ended the step, and nothing was answered. */
export type ReviewLimitEnd = ReviewWallEnd | ReviewUnpaidEnd

/** The one mint of a fault: what `stage` threw. */
export const hostReviewFaultOf = (
  stage: HostReviewFault['stage'],
  err: unknown,
): HostReviewFault => ({
  kind: 'host_fault',
  stage,
  detail: err instanceof Error ? err.message : String(err),
})
