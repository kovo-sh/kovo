/** How the stratified Tier 2 eval scores a conviction whose span-claim check did not end at the review wall. */
import { assertNever } from '../../src/shared/run-status.ts'
import type { SpanClaimFinding } from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import type { Tier2Assessment } from '../../src/server/verify/policy-corroboration/verdict.ts'

/** `unanswered`: the check gave no usable report, so the case says nothing about the reviewer. */
export function spanClaimEndOf(
  finding: SpanClaimFinding,
  settled: Tier2Assessment,
): { readonly answer: 'convicted' | 'acquitted' | 'unanswered'; readonly detail: string } {
  switch (finding.kind) {
    case 'consistent':
      return settled.tier === 'judged'
        ? { answer: 'convicted', detail: 'judged' }
        : { answer: 'acquitted', detail: settled.reason }
    case 'contradicted':
    case 'not_established':
      return { answer: 'acquitted', detail: `span_claim_${finding.kind}: ${finding.detail}` }
    case 'self_inconsistent':
    case 'decode_failed':
      return { answer: 'unanswered', detail: `span_claim_${finding.kind}: ${finding.detail}` }
    default:
      return assertNever(finding, 'SpanClaimFinding')
  }
}
