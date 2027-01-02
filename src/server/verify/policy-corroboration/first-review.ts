/**
 * A first review that ran before its pass (`streaming-tier2-coordinator.ts` starts one as soon as a proof round seals a
 * live effect), and what the pass makes of it once every fact of the run is recorded.
 *
 * Of an early review only a conviction is stored while the scan runs, and it is provisional (`judged-verdicts.ts`). The pass plans its cases on the final evidence and claims the
 * early review of each; what the wire no longer argues is never claimed, so it settles nothing and its conviction is withdrawn. A claimed answer
 * (`resumeFirstReview`) counts only for the probe it argued: a case that now argues another witness is argued like one never
 * reviewed, and so is one whose write was only accepted in one of the two cases and shown to have had an effect in the other.
 * On the same probe:
 *   - an acquittal stands, unless its case now shows a sibling fact its reviewer never saw: then it is held for the one second
 *     review of `sibling-policy-reopen.ts`, as it is when a sibling cited lines it did not read;
 *   - any other answer is settled again by the host gate on the final facts. A conviction that would now show a further
 *     identity read (it may excuse the actor), or an undecided answer beside any new fact, is no answer to this case
 *     either. A conviction that stands is held like an acquittal while a sibling may have cited lines it did not read, and
 *     is recorded even when the pass was aborted meanwhile: it was given in time.
 */
import {
  adjudicate,
  type Adjudication,
  type ConversationPass,
  type FaultSink,
  type ReviewableCase,
} from './attorney-conversation.ts'
import {
  leadFaulted,
  NOT_PAID,
  WALL_EXHAUSTED,
  type LeadJudgedOutcome,
} from './attorney-outcomes.ts'
import type { BriefedCase } from './attorney-runner.ts'
import type { ReviewedCase } from './conviction-cache.ts'
import { operationOf } from './prepared-pass.ts'
import { inspectedSpansOf, isAcquittal, type AssessedReview } from './sibling-policy-reopen.ts'
import { reviewTermsOf } from './verdict-facts-shared.ts'
import { settleTier2Assessment } from './verdict.ts'

/** A review that ended without an assessment: what its case settles as. */
export interface UnassessedReview {
  readonly kind: 'unassessed'
  readonly outcome: LeadJudgedOutcome
}

/**
 * What the host makes of a conversation that ended just now. Nothing is recorded here. Once the pass aborted, its lead was
 * already reported unsettled: a late verdict is never persisted behind the summary.
 */
const assessedReviewOf = (
  pass: ConversationPass,
  c: ReviewableCase,
  outcome: Adjudication,
  onFault: FaultSink,
): AssessedReview | UnassessedReview =>
  pass.signal.aborted
    ? { kind: 'unassessed', outcome: WALL_EXHAUSTED }
    : settledAnswerOf(pass, c, outcome, onFault)

/** The same for an answer whenever it was given: one the scan already had stands however the pass ends. */
function settledAnswerOf(
  pass: Pick<ConversationPass, 'repo'>,
  { lead, brief, packetSha256, effect, bearing, entry, probe }: ReviewableCase,
  outcome: Adjudication,
  onFault: FaultSink,
): AssessedReview | UnassessedReview {
  const unassessed = (end: LeadJudgedOutcome): UnassessedReview => ({
    kind: 'unassessed',
    outcome: end,
  })
  if (outcome.kind === 'wall_exhausted') return unassessed(WALL_EXHAUSTED)
  if (outcome.kind === 'not_paid') return unassessed(NOT_PAID)
  if (outcome.kind === 'host_fault') {
    onFault(outcome)
    const { stage, detail } = outcome
    return unassessed(leadFaulted({ leadId: lead.id, stage, detail }))
  }
  const verdict = settleTier2Assessment({
    operation: operationOf(lead),
    packetSha256,
    outcome,
    premise: brief,
    intakeCommitSha: pass.repo.intakeHeadSha,
    thinWire: { kind: 'live_effect', effect, bearing },
    preWriteOwner: entry.case.doc.preWriteOwner,
    probeResponse: probe.response,
  })
  return outcome.kind === 'replied'
    ? {
        kind: 'assessed',
        verdict,
        reply: outcome.reply,
        retrievedExchangeIds: outcome.retrievedExchangeIds,
        inspected: inspectedSpansOf(outcome.checks),
      }
    : { kind: 'assessed', verdict, reply: null, retrievedExchangeIds: null, inspected: [] }
}

/** One conversation of a case, and what the host settled it as. */
export interface CaseReview {
  readonly review: AssessedReview | UnassessedReview
  readonly outcome: Adjudication
}

/** One briefed case to its settled outcome: every review goes through here, the offline eval's too. It records nothing. */
export async function reviewCase(
  pass: ConversationPass,
  c: ReviewableCase,
  onFault: FaultSink,
): Promise<CaseReview> {
  const outcome = await adjudicate(pass, c)
  return { review: assessedReviewOf(pass, c, outcome, onFault), outcome }
}

/** One early review that ended with an answer. */
export interface AnsweredFirstReview {
  readonly review: AssessedReview
  /** What its conversation concluded, for the host gate to settle again on the final facts. */
  readonly outcome: Adjudication
}

export interface EarlyFirstReview {
  /** The case as its reviewer was shown it. */
  readonly sealed: ReviewedCase
  /** `null`: it was cut or the host failed it. Never rejects. */
  readonly ended: Promise<AnsweredFirstReview | null>
}

/** The first reviews a pass may use. */
export interface FirstReviews {
  /** The early review of the lead `c` argues; `null`: there is none to use, so the pass argues it. */
  readonly claim: (c: BriefedCase) => EarlyFirstReview | null
  /** Every case of the pass was offered: an early review nobody claimed answers nothing. */
  readonly releaseUnclaimed: () => void
}

/** A pass over a run that reviewed nothing early (every offline replay). */
export const NO_FIRST_REVIEWS: FirstReviews = {
  claim: () => null,
  releaseUnclaimed: () => undefined,
}

/** Argue `sealed` now. `null`: the review was cut or the host failed it, so nothing was learned. */
export async function argueFirstReview(
  pass: ConversationPass,
  sealed: BriefedCase,
): Promise<AnsweredFirstReview | null> {
  // A fault leaves no answer, so the pass argues the case again and counts what ends that review.
  const { review, outcome } = await reviewCase(pass, sealed, () => undefined)
  return review.kind === 'unassessed' ? null : { review, outcome }
}

type ResumedFirstReview =
  /** It is the first review of the case; `factsAdded`: an acquittal that never saw all its case shows now. */
  | { readonly kind: 'stands'; readonly review: AssessedReview; readonly factsAdded: boolean }
  | { readonly kind: 'argue_again' }

const termsOf = ({ question }: Pick<BriefedCase, 'question'>): string =>
  JSON.stringify(reviewTermsOf(question))

/** What an early answer on `sealed` is worth for `c`, the same lead on the run's final evidence. */
export function resumeFirstReview(
  pass: ConversationPass,
  c: BriefedCase,
  sealed: ReviewedCase,
  { review, outcome }: AnsweredFirstReview,
  onFault: FaultSink,
): ResumedFirstReview {
  // An answer, an acquittal included, is about the one probe its reviewer was shown.
  if (termsOf(c) !== termsOf(sealed) || c.effect.probeExchangeId !== sealed.effect.probeExchangeId)
    return { kind: 'argue_again' }
  // Its reviewer was told that nobody saw the write change anything and the wire now shows what it did, or it was told of an
  // effect that the final facts no longer show.
  if ((sealed.effect.kind === 'accepted_write') !== (c.effect.kind === 'accepted_write'))
    return { kind: 'argue_again' }
  const seen = new Set(sealed.shownDenials)
  const factsAdded = c.shownDenials.some(key => !seen.has(key))
  if (isAcquittal({ kind: 'wave_one', review })) return { kind: 'stands', review, factsAdded }
  const seenIdentity = new Set(sealed.shownIdentityKeys)
  const identityAdded = c.shownIdentityKeys.some(key => !seenIdentity.has(key))
  if (review.verdict.tier === 'judged' ? identityAdded : factsAdded) return { kind: 'argue_again' }
  // The packet its reviewer read, under the effect and premise the final evidence settles.
  const settled = settledAnswerOf(
    pass,
    { ...c, packetSha256: sealed.packetSha256 },
    outcome,
    onFault,
  )
  return settled.kind === 'assessed'
    ? { kind: 'stands', review: settled, factsAdded: false }
    : { kind: 'argue_again' }
}
