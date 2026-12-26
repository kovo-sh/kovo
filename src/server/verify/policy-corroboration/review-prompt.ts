/**
 * A reviewer's system prompt, branded with the evidence its case rests on. Every section names the evidence it applies to, so
 * a rule about recorded exchanges never reaches a review that has none, and a prompt built for one evidence does not type as
 * another's.
 */

/**
 *   - `sealed_wire`: a live effect the wire proved;
 *   - `recorded_wire_unproved`: recorded exchanges that prove no effect (a kernel-rejected lead, a raw served exchange);
 *   - `source_claim`: a claim about the source, with no recorded exchange (a board lead).
 */
export type ReviewEvidence = 'sealed_wire' | 'recorded_wire_unproved' | 'source_claim'

declare const reviewPromptBrand: unique symbol
export type ReviewPrompt<E extends ReviewEvidence> = string & { readonly [reviewPromptBrand]: E }

export interface PromptSection {
  readonly appliesTo: readonly ReviewEvidence[]
  /** Rendered verbatim: a section carries its own line breaks, so one can end mid-line. */
  readonly text: string
}

/** A section every review reads. */
export const everyReview = (text: string): PromptSection => ({
  appliesTo: ['sealed_wire', 'recorded_wire_unproved', 'source_claim'],
  text,
})

/** A section about recorded exchanges: only a review that has some reads it. */
export const wireReview = (text: string): PromptSection => ({
  appliesTo: ['sealed_wire', 'recorded_wire_unproved'],
  text,
})

/** A section about a claim with no recorded exchange. */
export const sourceClaimReview = (text: string): PromptSection => ({
  appliesTo: ['source_claim'],
  text,
})

/** The one mint of a `ReviewPrompt`: the sections that apply to `evidence`, in order. */
export function buildReviewPrompt<E extends ReviewEvidence>(
  evidence: E,
  sections: readonly PromptSection[],
): ReviewPrompt<E> {
  const applicable = sections.filter(s => s.appliesTo.includes(evidence))
  return applicable.map(s => s.text).join('') as ReviewPrompt<E>
}
