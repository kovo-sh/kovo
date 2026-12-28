/**
 * What a well-cited `INSUFFICIENT_EVIDENCE` still owes: a reviewer that cited both the unguarded path and a restriction, yet
 * decided nothing, either lacks a concrete fact or hedged. It is asked once, in the same conversation, which of the two it
 * is; the question favors no label. `attorney-runner.ts` decides when it is asked and when a fresh conversation follows.
 */
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import type { SpanVerification } from './span-attestor.ts'
import { SUBMIT_VERDICT_TOOL_NAME } from './submit-verdict.ts'
import { CITATION_ROLES } from './verdict-facts-shared.ts'

/**
 * `INSUFFICIENT_EVIDENCE` with a span of every role that resolved at the intake commit (`checks`: one per citation, in
 * order). An acquittal, an uncited reply and one citing lines that do not exist never qualify.
 */
export const isWellCitedInsufficient = (
  { label, citations }: Pick<DefenseAttorneyReply, 'label' | 'citations'>,
  checks: readonly SpanVerification[],
): boolean =>
  label === 'INSUFFICIENT_EVIDENCE' &&
  CITATION_ROLES.every(role =>
    citations.some((c, i) => c.role === role && checks[i]?.kind === 'verified'),
  )

export const MISSING_FACT_QUESTION = `\
${SUBMIT_VERDICT_TOOL_NAME} held (missing_fact): you submitted INSUFFICIENT_EVIDENCE while citing both an unguarded path
(role unguarded_path) and a restriction (role restriction) on the same entity. Settle which of these holds:
- A fact you need in order to decide is missing: submit INSUFFICIENT_EVIDENCE again and name in missingFact the exact,
  concrete wire or source fact that is missing.
- Every fact you need is already present: submit EXPLICIT_RESTRICTION_VIOLATED or INTENTIONALLY_OPEN_OR_UNSPECIFIED,
  whichever that evidence supports.
No answer is preferred, and every rule of your instructions still applies. Call ${SUBMIT_VERDICT_TOOL_NAME} again. This is asked once.`
