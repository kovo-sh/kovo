/** How the review pass asks the span-claim check about one verdict, and what the run timeline keeps of it. */
import type { ReviewPacket, ReviewTimeline } from '../../observability/post-loop-review.ts'
import type { CitedLines, VerdictCard } from '../../observability/post-loop-verdict-records.ts'
import { unpaidError } from './attorney-outcomes.ts'
import { hostReviewFaultOf } from './host-review-fault.ts'
import type { ReadImpact } from './read-impact.ts'
import type { DefenseAttorneyReply } from './reviewer-reply.ts'
import {
  maskedSpanText,
  type CitedSpan,
  type PinnedRepo,
  type PolicySpanVerification,
  type SourceLiveness,
  type SpanVerification,
  type VerifiedPolicyDisclaimerSpan,
} from './span-attestor.ts'
import type {
  SpanClaimCheck,
  SpanClaimCheckInput,
  SpanClaimOutcome,
  SpanClaimReview,
  SpanClaimSpan,
} from './span-claim-check.ts'
import { SUBMIT_VERDICT_TOOL_NAME } from './submit-verdict.ts'
import { SOURCE_FACT_KEYS, type CitationRole } from './verdict-facts-shared.ts'

/** The one answer to a conviction resting on a claim the evidence does not establish: the exact finding, no hint of a label. */
export const unestablishedCorrectionOf = (detail: string): string => `\
${SUBMIT_VERDICT_TOOL_NAME} rejected (span_claim_not_established): a separate check of your claims against the lines you cited
and the recorded exchanges found nothing that establishes this claim, and nothing that refutes it (claim -> evidence):
  ${detail}
Read that evidence again and decide anew. Drop the claim, or cite the lines or the recorded exchange that establish it. State
only what they show, and choose the label the remaining evidence supports. Then call ${SUBMIT_VERDICT_TOOL_NAME} again. This is
the only correction: the whole check runs again on it, and any finding ends this review without a verdict.`

/** The one answer to a conviction with a claim the evidence contradicts: the exact finding, no hint of a label. */
export const contradictedCorrectionOf = (detail: string): string => `\
${SUBMIT_VERDICT_TOOL_NAME} rejected (span_claim_mismatch): a separate check of your claims against the lines you cited
and the recorded exchanges found evidence that contradicts them (claim -> evidence):
  ${detail}
Read that evidence again and decide anew. State only what the cited lines and the recorded exchanges show, and choose the label
the remaining evidence supports. Then call ${SUBMIT_VERDICT_TOOL_NAME} again. This is the only correction: the whole check runs
again on it, and any finding ends this review without a verdict.`

/** What the timeline shows document lines were cited for: no role a code citation can have. */
const POLICY_TEXT_ROLE = 'policy_text'

const spanCheckOf = (
  check: SpanVerification | PolicySpanVerification | undefined,
): VerdictCard['citations'][number]['check'] => {
  if (check === undefined) return null
  return check.kind === 'verified'
    ? { kind: 'verified' }
    : { kind: 'rejected', reason: check.reason }
}

/** A decoded verdict with the check of each cited span (`checks`, `policyChecks`: one per citation, in order). */
export const verdictCardOf = (
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
  policyChecks: readonly PolicySpanVerification[],
): VerdictCard => ({
  label: reply.label,
  violationCase: reply.violationCase,
  steelmanDefense: reply.steelmanDefense,
  facts: Object.fromEntries(SOURCE_FACT_KEYS.map(key => [key, reply[key]])),
  citations: [
    ...reply.citations.map(({ path, startLine, endLine, role }, i) => ({
      ...{ path, startLine, endLine, role },
      check: spanCheckOf(checks[i]),
    })),
    ...reply.policyDisclaimerCitations.map(({ path, startLine, endLine }, i) => ({
      ...{ path, startLine, endLine, role: POLICY_TEXT_ROLE },
      check: spanCheckOf(policyChecks[i]),
    })),
  ],
})

/** What a check needs of its pass. */
export interface CheckingPass {
  readonly repo: PinnedRepo
  readonly liveness: SourceLiveness
  readonly timeline: ReviewTimeline
  readonly attorney: { readonly spanClaims: SpanClaimCheck }
  readonly signal: AbortSignal
}

/** One check, watched by the run timeline. What it throws is the host's fault, never a finding. */
export async function checked(
  pass: CheckingPass,
  packet: ReviewPacket,
  cited: readonly CitedLines[],
  inputOf: () => SpanClaimCheckInput,
): Promise<SpanClaimOutcome> {
  const checking = pass.timeline.factChecking(packet, cited)
  try {
    const finding = await pass.attorney.spanClaims.verify(inputOf(), pass.signal, checking.watch)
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

export interface CheckedClaim {
  readonly packet: ReviewPacket
  readonly review: SpanClaimReview
  readonly reply: DefenseAttorneyReply
}

/** The fresh-context check of one would-be conviction's claims against its verified spans. */
export function checkSpanClaims(
  pass: CheckingPass,
  {
    packet,
    review,
    reply,
    verified,
    readImpact,
  }: CheckedClaim & {
    /** Index-aligned: every citation of the reply verified, in order. */
    readonly verified: readonly CitedSpan[]
    readonly readImpact: ReadImpact
  },
): Promise<SpanClaimOutcome> {
  const cited = verified.map(({ path, startLine, endLine }, i) => ({
    ...{ path, startLine, endLine, role: reply.citations[i]!.role },
  }))
  return checked(pass, packet, cited, () => ({
    kind: 'conviction',
    review,
    violationCase: reply.violationCase,
    steelmanDefense: reply.steelmanDefense,
    platformGlobalAuthority: reply.platformGlobalAuthority,
    executedBranchData: reply.executedBranchData,
    executedBranchPolicy: reply.executedBranchPolicy,
    restrictionBasis: reply.restrictionBasis,
    requirementBasis: reply.requirementBasis,
    effectDataClass: reply.effectDataClass,
    ...(reply.citedDefectClass === undefined ? {} : { citedDefectClass: reply.citedDefectClass }),
    readImpact,
    citedSpans: verified.map((span, i) => ({
      ...cited[i]!,
      text: maskedSpanText(pass.liveness, pass.repo, span),
    })),
  }))
}

interface VerifiedCode {
  readonly span: CitedSpan
  readonly role: CitationRole
}

/** The code an acquittal cites: only what resolved (`checks`: one per citation of the reply, in order). */
export const verifiedCodeOf = (
  reply: DefenseAttorneyReply,
  checks: readonly SpanVerification[],
): readonly VerifiedCode[] =>
  checks.flatMap((c, i) =>
    c.kind === 'verified' ? [{ span: c.span, role: reply.citations[i]!.role }] : [],
  )

export const citedLinesOf = ({ span: { path, startLine, endLine }, role }: VerifiedCode) => ({
  ...{ path, startLine, endLine, role },
})

/** That code as a check is shown it: committed lines, non-executable text masked. */
export const shownCodeOf = (
  pass: Pick<CheckingPass, 'liveness' | 'repo'>,
  code: readonly VerifiedCode[],
): readonly SpanClaimSpan[] =>
  code.map(cited => ({
    ...citedLinesOf(cited),
    text: maskedSpanText(pass.liveness, pass.repo, cited.span),
  }))

/** The fresh-context check of the committed policy text one acquittal rests on. */
export function checkPolicyDisclaimer(
  pass: CheckingPass,
  {
    packet,
    review,
    reply,
    checks,
    policySpans,
  }: CheckedClaim & {
    /** One per citation of the reply, in order; only those that resolved are shown. */
    readonly checks: readonly SpanVerification[]
    readonly policySpans: readonly VerifiedPolicyDisclaimerSpan[]
  },
): Promise<SpanClaimOutcome> {
  const code = verifiedCodeOf(reply, checks)
  const cited = [
    ...code.map(citedLinesOf),
    ...policySpans.map(({ path, startLine, endLine }) => ({
      ...{ path, startLine, endLine, role: POLICY_TEXT_ROLE },
    })),
  ]
  const { violationCase, steelmanDefense, addressedDenials } = reply
  return checked(pass, packet, cited, () => ({
    kind: 'policy_disclaimer_acquittal',
    ...{ review, violationCase, steelmanDefense, addressedDenials, policySpans },
    citedSpans: shownCodeOf(pass, code),
  }))
}
