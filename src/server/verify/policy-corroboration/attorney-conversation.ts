/**
 * How one case is argued: its one conversation, and the verdict it ended with, decoded fail closed with every citation resolved
 * at the pinned intake commit (`attorney-runner.ts` states the rule and settles what comes out).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { ReviewPacket } from '../../observability/post-loop-review.ts'
import type { VerdictCard } from '../../observability/post-loop-verdict-records.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { AttorneyInvocation, BriefedCase, Tier2JudgedPass } from './attorney-runner.ts'
import type { DefenseCaseDoc } from './case-doc.ts'
import {
  hostReviewFaultOf,
  type HostReviewFault,
  type ReviewLimitEnd,
} from './host-review-fault.ts'
import type { OmittedExchangeId } from './omitted-exchange-tools.ts'
import { statedVerdictOf, type AttorneyOutcome, type ReviewerReply } from './reviewer-reply.ts'
import { verifyCitedSpans, type SpanVerification } from './span-attestor.ts'
import { decodeSubmitVerdict } from './submit-verdict.ts'

/** What a conversation needs of the pass it belongs to. */
export type ConversationPass = Pick<
  Tier2JudgedPass,
  'repo' | 'attorney' | 'liveness' | 'timeline' | 'signal'
>

/** What arguing and settling one case reads of it. Every {@link BriefedCase} is one. */
export type ReviewableCase = ReviewPacket &
  Pick<BriefedCase, 'brief' | 'probe' | 'effect' | 'bearing'> & {
    readonly lead: Pick<StoredVerificationLead, 'id' | 'method' | 'pathTemplate'>
    readonly entry: { readonly case: { readonly doc: Pick<DefenseCaseDoc, 'preWriteOwner'> } }
  }

/** Told of each host error that ended a conversation. */
export type FaultSink = (fault: HostReviewFault) => void

export type Adjudication =
  | Exclude<AttorneyOutcome, { kind: 'replied' }>
  | (Extract<AttorneyOutcome, { kind: 'replied' }> & {
      /** The omitted exchanges the conversation had read when it gave this verdict. */
      readonly retrievedExchangeIds: readonly OmittedExchangeId[]
    })
  | ReviewLimitEnd
  | HostReviewFault

/** A decoded verdict with the check of each cited span (`checks`: one per citation, in order). */
const verdictCardOf = (
  { confidence, reasoning, citations }: ReviewerReply,
  checks: readonly SpanVerification[],
): VerdictCard => ({
  ...statedVerdictOf(confidence),
  reasoning,
  citations: citations.map(({ path, startLine, endLine }, i) => {
    const check = checks[i]
    return {
      ...{ path, startLine, endLine },
      check:
        check === undefined
          ? null
          : check.kind === 'verified'
            ? { kind: 'verified' }
            : { kind: 'rejected', reason: check.reason },
    }
  }),
})

/** The review of one case: one conversation, and no retry of it, for that would re-roll a verdict. */
export async function adjudicate(
  pass: ConversationPass,
  sealed: ReviewableCase,
): Promise<Adjudication> {
  const { brief, packetSha256, leadId } = sealed
  const read = new Set<OmittedExchangeId>()
  let invocation: AttorneyInvocation
  try {
    invocation = await pass.attorney.argue(brief, pass.signal, id => read.add(id))
  } catch (err) {
    pass.timeline.threw(sealed, err)
    return hostReviewFaultOf('attorney', err)
  }
  switch (invocation.kind) {
    case 'host_fault':
    case 'wall_exhausted':
    case 'not_paid':
      return invocation
    case 'no_verdict':
      return { kind: 'failed', detail: invocation.detail }
    case 'submitted': {
      const parse = decodeSubmitVerdict(invocation.args, brief)
      if (parse.kind === 'malformed') return { kind: 'malformed', parse }
      const { reply } = parse
      const checks = verifyCitedSpans(pass.liveness, pass.repo, reply.citations)
      pass.timeline.verdictGiven({ packetSha256, leadId }, () => verdictCardOf(reply, checks))
      return { kind: 'replied', reply, checks, retrievedExchangeIds: [...read] }
    }
    default:
      return assertNever(invocation, 'AttorneyInvocation')
  }
}
