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

/** The one mint of a fault: what `stage` threw. */
export const hostReviewFaultOf = (
  stage: HostReviewFault['stage'],
  err: unknown,
): HostReviewFault => ({
  kind: 'host_fault',
  stage,
  detail: err instanceof Error ? err.message : String(err),
})
