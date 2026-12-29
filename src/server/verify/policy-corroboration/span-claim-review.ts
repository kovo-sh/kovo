/** How the review pass asks the span-claim check about one would-be conviction, and what the run timeline keeps of it. */
import type { ReviewPacket, ReviewTimeline } from '../../observability/post-loop-review.ts'
import type { VerdictCard } from '../../observability/post-loop-verdict-records.ts'
import { unpaidError } from './attorney-outcomes.ts'
import { hostReviewFaultOf } from './host-review-fault.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import {
  maskedSpanText,
  type CitedSpan,
  type PinnedRepo,
  type SourceLiveness,
  type SpanVerification,
} from './span-attestor.ts'
import type { SpanClaimCheck, SpanClaimOutcome, SpanClaimReview } from './span-claim-check.ts'
import { SUBMIT_VERDICT_TOOL_NAME } from './submit-verdict.ts'
import { SOURCE_FACT_KEYS } from './verdict-facts-shared.ts'

/** The one answer to a conviction resting on a claim the evidence does not establish: the exact finding, no hint of a label. */
export const unestablishedCorrectionOf = (detail: string): string => `\
${SUBMIT_VERDICT_TOOL_NAME} rejected (span_claim_not_established): a separate check of your claims against the lines you cited
and the recorded exchanges found nothing that establishes this claim, and nothing that refutes it (claim -> evidence):
  ${detail}
Read that evidence again and decide anew. Drop the claim, or cite the lines or the recorded exchange that establish it. State
only what they show, and choose the label the remaining evidence supports: when the violation rests on that claim and nothing
establishes it, that is another label, not the same violation reworded. Then call ${SUBMIT_VERDICT_TOOL_NAME} again. This is the only
correction: the whole check runs again on it, and any finding ends this review without a verdict.`

/** The one answer to a conviction with a claim the evidence contradicts: the exact finding, no hint of a label. */
export const contradictedCorrectionOf = (detail: string): string => `\
${SUBMIT_VERDICT_TOOL_NAME} rejected (span_claim_mismatch): a separate check of your claims against the lines you cited
and the recorded exchanges found evidence that contradicts them (claim -> evidence):
  ${detail}
Read that evidence again and decide anew. State only what the cited lines and the recorded exchanges show, and choose the label
the remaining evidence supports: when the violation rests on a contradicted claim, that is another label, not the same
violation reworded. Then call ${SUBMIT_VERDICT_TOOL_NAME} again. This is the only correction: the whole check runs again on it, and
any finding ends this review without a verdict.`

/** A decoded verdict with the check of each cited span (`checks`: one per citation, in order). */
export const verdictCardOf = (
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
): VerdictCard => ({
  label: reply.label,
  violationCase: reply.violationCase,
  steelmanDefense: reply.steelmanDefense,
  facts: Object.fromEntries(SOURCE_FACT_KEYS.map(key => [key, reply[key]])),
  citations: reply.citations.map(({ path, startLine, endLine, role }, i) => {
    const check = checks[i]
    return {
      ...{ path, startLine, endLine, role },
      check:
        check === undefined
          ? null
          : check.kind === 'verified'
            ? { kind: 'verified' }
            : { kind: 'rejected', reason: check.reason },
    }
  }),
})

/** The fresh-context check of one would-be conviction's claims against its verified spans. */
export async function checkSpanClaims(
  pass: {
    readonly repo: PinnedRepo
    readonly liveness: SourceLiveness
    readonly timeline: ReviewTimeline
    readonly attorney: { readonly spanClaims: SpanClaimCheck }
    readonly signal: AbortSignal
  },
  claim: {
    readonly packet: ReviewPacket
    readonly review: SpanClaimReview
    readonly reply: DefenseAttorneyReply
    /** Index-aligned: every citation of the reply verified, in order. */
    readonly verified: readonly CitedSpan[]
  },
): Promise<SpanClaimOutcome> {
  const { packet, review, reply, verified } = claim
  const cited = verified.map(({ path, startLine, endLine }, i) => ({
    ...{ path, startLine, endLine, role: reply.citations[i]!.role },
  }))
  const checking = pass.timeline.factChecking(packet, cited)
  try {
    const finding = await pass.attorney.spanClaims.verify(
      {
        review,
        violationCase: reply.violationCase,
        steelmanDefense: reply.steelmanDefense,
        platformGlobalAuthority: reply.platformGlobalAuthority,
        executedBranchData: reply.executedBranchData,
        executedBranchPolicy: reply.executedBranchPolicy,
        restrictionBasis: reply.restrictionBasis,
        requirementBasis: reply.requirementBasis,
        citedSpans: verified.map((span, i) => ({
          ...cited[i]!,
          text: maskedSpanText(pass.liveness, pass.repo, span),
        })),
      },
      pass.signal,
      checking.watch,
    )
    if (finding.kind === 'wall_exhausted')
      checking.failed(new Error('The review wall ended before the check answered.'))
    else if (finding.kind === 'not_paid') checking.failed(unpaidError())
    else checking.ended(finding)
    return finding
  } catch (err) {
    checking.failed(err)
    pass.timeline.threw(packet, err)
    return hostReviewFaultOf('span_claim', err)
  }
}
