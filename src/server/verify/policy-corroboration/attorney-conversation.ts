/**
 * How one case is argued: its attorney conversation, the verdicts that go back into it, and the one fresh conversation a
 * well-cited `INSUFFICIENT_EVIDENCE` earns (`attorney-runner.ts` states the rule and settles what comes out).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  AttorneyInvocation,
  BriefedCase,
  Tier2JudgedPass,
  VerdictCorrection,
} from './attorney-runner.ts'
import {
  hostReviewFaultOf,
  type HostReviewFault,
  type ReviewLimitEnd,
} from './host-review-fault.ts'
import { isWellCitedInsufficient, MISSING_FACT_QUESTION } from './insufficient-evidence-followup.ts'
import {
  disclaimerAfterCheck,
  disclaimerClaimOf,
  disclaimerCorrectionOf,
  NO_DISCLAIMER,
  type DisclaimerClaim,
  type HeldDisclaimer,
} from './policy-disclaimer-claim.ts'
import { ceilingCorrectionOf, checkPrivilegeCeilingClaim } from './privilege-ceiling-check.ts'
import { convictionBeforeSpanClaimOf, type AdjudicatedOutcome } from './reviewer-reply.ts'
import { verifyCitedSpans, verifyPolicyDisclaimerSpans } from './span-attestor.ts'
import type { SpanClaimOutcome } from './span-claim-check.ts'
import {
  checkPolicyDisclaimer,
  checkSpanClaims,
  contradictedCorrectionOf,
  unestablishedCorrectionOf,
  verdictCardOf,
} from './span-claim-review.ts'
import { decodeSubmitVerdict } from './submit-verdict.ts'

/** What a conversation needs of the pass it belongs to. */
export type ConversationPass = Pick<
  Tier2JudgedPass,
  'repo' | 'attorney' | 'liveness' | 'timeline' | 'signal'
>

export type CountSpanClaim = (outcome: SpanClaimOutcome) => void

/** What one pass counts of its conversations. */
export interface ReviewTally {
  readonly checked: CountSpanClaim
  readonly sentBack: () => void
  readonly clarified: () => void
  readonly retried: () => void
}

export type Adjudication = AdjudicatedOutcome | ReviewLimitEnd | HostReviewFault

/** What one review keeps across its conversations: the policy text its acquittals answer for. */
interface ReviewMemory {
  disclaimer: HeldDisclaimer
}

/**
 * One submission, decoded fail closed, every citation resolved at the pinned intake commit, with the check its mint
 * requires; the check is asked only about a conviction nothing else refuses, or an acquittal that rests on policy text or
 * answers for an observed increase in access. One that needs both is asked about its text first: refused text stays refused,
 * so its ceiling is checked only once the text holds.
 */
async function assess(
  pass: ConversationPass,
  { brief, review, packetSha256, leadId }: BriefedCase,
  args: unknown,
  count: CountSpanClaim,
  memory: ReviewMemory,
): Promise<Adjudication> {
  const packet = { packetSha256, leadId }
  const parse = decodeSubmitVerdict(args, brief)
  switch (parse.kind) {
    case 'malformed':
      return { kind: 'malformed', parse }
    case 'fact_rejected':
      // The last call left out or contradicted one of its own structured facts: no verdict was submitted.
      return { kind: 'failed', detail: `${parse.reason}: ${parse.detail}` }
    case 'parsed':
      break
    default:
      return assertNever(parse, 'SubmitVerdictDecode')
  }
  const { reply } = parse
  const checks = verifyCitedSpans(pass.liveness, pass.repo, reply.citations)
  const outcome = { kind: 'replied', reply, checks } as const
  const { liveness, repo } = pass
  const policyChecks = verifyPolicyDisclaimerSpans(liveness, repo, reply.policyDisclaimerCitations)
  pass.timeline.verdictGiven(packet, () => verdictCardOf(reply, checks, policyChecks))
  const intakeCommitSha = pass.repo.intakeHeadSha
  const argued = convictionBeforeSpanClaimOf({ reply, checks, premise: brief, intakeCommitSha })
  const ceilingOf = () => checkPrivilegeCeilingClaim(pass, { packet, review, reply, checks })
  let spanClaim: SpanClaimOutcome
  if (argued.kind === 'convicted') {
    spanClaim = await checkSpanClaims(pass, { packet, review, reply, verified: argued.spans })
  } else {
    const disclaimed: DisclaimerClaim =
      argued.reason === 'label_intentionally_open'
        ? disclaimerClaimOf(reply, policyChecks, memory.disclaimer)
        : { kind: 'none' }
    switch (disclaimed.kind) {
      case 'none':
        // The mint reports this same gap first, so no check ran and there is no report to read.
        if (
          argued.reason !== 'label_intentionally_open' ||
          brief.acquittalObligation !== 'privilege_ceiling'
        )
          return { ...outcome, spanClaim: { kind: 'decode_failed', detail: argued.reason } }
        spanClaim = await ceilingOf()
        break
      case 'held': {
        memory.disclaimer = disclaimed.held
        const { finding, policyDisclaimerCitations } = disclaimed.held
        return {
          ...outcome,
          reply: { ...reply, policyDisclaimerCitations },
          spanClaim: finding,
        }
      }
      case 'to_check': {
        const claim = { packet, review, reply, checks, policySpans: disclaimed.spans }
        const text = await checkPolicyDisclaimer(pass, claim)
        spanClaim = text
        if (
          text.kind === 'host_fault' ||
          text.kind === 'wall_exhausted' ||
          text.kind === 'not_paid'
        )
          break
        memory.disclaimer = disclaimerAfterCheck(reply, text)
        if (memory.disclaimer.kind !== 'none' || brief.acquittalObligation !== 'privilege_ceiling')
          break
        count(text)
        const ceiling = await ceilingOf()
        // Both hold: the one finding the mint reads carries the text's quote and the ceiling.
        spanClaim = ceiling.kind === 'consistent' ? { ...text, ...ceiling } : ceiling
        break
      }
      default:
        return assertNever(disclaimed, 'DisclaimerClaim')
    }
  }
  switch (spanClaim.kind) {
    case 'host_fault':
    case 'wall_exhausted':
    case 'not_paid':
      return spanClaim
    case 'consistent':
    case 'contradicted':
    case 'not_established':
    case 'decode_failed':
      count(spanClaim)
      return { ...outcome, spanClaim }
    default:
      return assertNever(spanClaim, 'SpanClaimOutcome')
  }
}

/** One submission assessed inside a conversation. */
interface Assessed {
  readonly args: string
  readonly end: Adjudication
}

/**
 * Where one conversation stands. `open`: the submissions assessed so far, in order, and which of its corrections it has
 * used (`ceilingAsked`: an acquittal was told its cited lines set no ceiling); each is given once, in either order. `refuted`: the check withheld a conviction for good, and nothing submitted
 * later replaces it.
 */
type Conversation =
  | {
      readonly kind: 'open'
      readonly assessed: readonly Assessed[]
      readonly sentBack: boolean
      readonly clarified: boolean
      readonly ceilingAsked: boolean
    }
  | { readonly kind: 'refuted'; readonly end: Adjudication }

/** What the same call already settled in this conversation. */
const endOf = (assessed: readonly Assessed[], args: unknown): Adjudication | undefined => {
  const text = JSON.stringify(args)
  return assessed.find(a => a.args === text)?.end
}

/**
 * One conversation and what it settles with. A verdict is checked while the conversation is open: a conviction with a claim
 * the check contradicted or found not established goes back once with the exact finding, and the call that follows is
 * assessed whole, from scratch. A second such finding settles the conversation whatever follows. A reviewer that
 * repeats an assessed call, or ends without another, keeps what that call settled: the same claims are never checked
 * twice, so no second draw can pass them. A well-cited `INSUFFICIENT_EVIDENCE` is asked once which fact is missing, also
 * after a conviction was sent back, whatever the finding. An acquittal whose policy text does not hold goes back too
 * (`policy-disclaimer-claim.ts`), and so does, once, one whose cited lines set no ceiling on an observed increase in access.
 */
async function converse(
  pass: ConversationPass,
  sealed: BriefedCase,
  tally: ReviewTally,
  memory: ReviewMemory,
): Promise<Adjudication> {
  let state: Conversation = {
    ...{ kind: 'open', assessed: [] },
    ...{ sentBack: false, clarified: false, ceilingAsked: false },
  }
  /** Moves the conversation on by one assessed submission; it reads the state only after the check has ended. */
  const correctionAfter = (
    args: unknown,
    before: HeldDisclaimer,
    end: Adjudication,
  ): string | null => {
    switch (state.kind) {
      case 'refuted':
        return null
      case 'open':
        break
      default:
        return assertNever(state, 'Conversation')
    }
    const open = { ...state, assessed: [...state.assessed, { args: JSON.stringify(args), end }] }
    state = open
    if (end.kind !== 'replied') return null
    const { spanClaim } = end
    if (end.reply.label === 'INTENTIONALLY_OPEN_OR_UNSPECIFIED') {
      // While policy text is held, the finding is about that text, never about a ceiling.
      if (memory.disclaimer.kind !== 'none')
        return disclaimerCorrectionOf(before, memory.disclaimer)
      const refused = spanClaim.kind === 'contradicted' || spanClaim.kind === 'not_established'
      if (!refused || open.ceilingAsked) return null
      state = { ...open, ceilingAsked: true }
      return ceilingCorrectionOf(spanClaim.detail)
    }
    switch (spanClaim.kind) {
      case 'contradicted':
      case 'not_established':
        if (open.sentBack) {
          state = { kind: 'refuted', end }
          return null
        }
        state = { ...open, sentBack: true }
        tally.sentBack()
        return spanClaim.kind === 'contradicted'
          ? contradictedCorrectionOf(spanClaim.detail)
          : unestablishedCorrectionOf(spanClaim.detail)
      case 'consistent':
      case 'decode_failed':
        break
      default:
        return assertNever(spanClaim, 'SpanClaimFinding')
    }
    if (open.clarified || !isWellCitedInsufficient(end.reply, end.checks)) return null
    state = { ...open, clarified: true }
    tally.clarified()
    return MISSING_FACT_QUESTION
  }
  const correctionOf: VerdictCorrection = async args => {
    if (state.kind === 'refuted' || endOf(state.assessed, args) !== undefined) return null
    const before = memory.disclaimer
    return correctionAfter(args, before, await assess(pass, sealed, args, tally.checked, memory))
  }
  /** What a conversation that reached no limit settles with. */
  const settledBy = async (
    last: Extract<AttorneyInvocation, { kind: 'submitted' | 'no_verdict' }>,
  ): Promise<Adjudication> => {
    switch (state.kind) {
      case 'refuted':
        return state.end
      case 'open':
        return last.kind === 'no_verdict'
          ? (state.assessed.at(-1)?.end ?? { kind: 'failed', detail: last.detail })
          : (endOf(state.assessed, last.args) ??
              (await assess(pass, sealed, last.args, tally.checked, memory)))
      default:
        return assertNever(state, 'Conversation')
    }
  }
  let invocation: AttorneyInvocation
  try {
    invocation = await pass.attorney.argue(sealed.brief, pass.signal, correctionOf)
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
    case 'submitted':
      return settledBy(invocation)
    default:
      return assertNever(invocation, 'AttorneyInvocation')
  }
}

/** The second review of a reopened case (`sibling-policy-reopen.ts`): one conversation, and no retry of it. */
export const adjudicateReopened = (
  pass: ConversationPass,
  reopened: BriefedCase,
  tally: ReviewTally,
): Promise<Adjudication> => converse(pass, reopened, tally, { disclaimer: NO_DISCLAIMER })

/**
 * The review of one case: its conversation, and the one fresh retry a well-cited `INSUFFICIENT_EVIDENCE` earns. Policy text
 * the first one could not verify stays with the retry: a new conversation is no way to drop it.
 */
export async function adjudicate(
  pass: ConversationPass,
  sealed: BriefedCase,
  tally: ReviewTally,
): Promise<Adjudication> {
  const memory: ReviewMemory = { disclaimer: NO_DISCLAIMER }
  const end = await converse(pass, sealed, tally, memory)
  const undecided = end.kind === 'replied' && isWellCitedInsufficient(end.reply, end.checks)
  // A conviction withheld for good is no `INSUFFICIENT_EVIDENCE`, so it never earns the retry.
  if (!undecided || pass.signal.aborted) return end
  tally.retried()
  const retry = await converse(pass, sealed, tally, memory)
  switch (retry.kind) {
    case 'replied':
    case 'wall_exhausted':
      return retry
    case 'host_fault':
      // Reported beside the first answer, which it does not erase.
      if (!pass.signal.aborted) tally.checked(retry)
      return end
    case 'failed':
    case 'malformed':
    case 'not_paid':
      return end
    default:
      return assertNever(retry, 'Adjudication')
  }
}
