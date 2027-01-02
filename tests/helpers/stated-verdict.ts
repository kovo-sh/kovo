/** The verdict keys of raw `submit_verdict` arguments in Tier 2 review tests. */
import {
  statedVerdictOf,
  VERDICT_CONFIDENCES,
  type ReviewPolarity,
  type ViolationConfidence,
} from '../../src/server/verify/policy-corroboration/reviewer-reply.ts'

/**
 * How `submit_verdict` states one stored level. Spread over other arguments it replaces their whole verdict: the
 * `violationConfidence` of a spread conviction never survives beside an acquittal.
 */
export function statedAs(level: string): {
  readonly verdict: ReviewPolarity
  readonly violationConfidence: ViolationConfidence | undefined
} {
  const confidence = VERDICT_CONFIDENCES.find(c => c === level)
  if (confidence === undefined) throw new Error(`not a stored level: ${level}`)
  return { violationConfidence: undefined, ...statedVerdictOf(confidence) }
}
