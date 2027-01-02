/**
 * The ONE post-loop review pass over a run's open `verification_leads`, pure over its ports (the live run close and the
 * offline replays drive the SAME function; only the `AttorneyPort` differs).
 *
 * Per case, the host:
 *   1. decides at `$0` what review it earns (`unified-intake.ts`): a sealed LIVE effect is argued here; a vetoed lead, one
 *      no live effect was sealed for (a board post included), and one an earlier close of the run acquitted or convicted on
 *      the same evidence (`acquittal-cache.ts`, `conviction-cache.ts`) are not;
 *   2. projects the blinded case file from the ONE witness picked by host wire facts (an endpoint whose witness settled
 *      `abstain.label_intentionally_open` is never re-argued on another draw) and draws
 *      the per-call `submit_verdict` label permutation (`host-draw.ts`);
 *   3. hands the brief to ONE attorney conversation, and to at most one more, fresh and isolated, under one narrow
 *      rule: the first ended `label_insufficient_evidence` although it cited both an `unguarded_path` and a
 *      `restriction`, even after it was asked once, in the conversation, which fact is missing (`insufficient-
 *      evidence-followup.ts`). No other end earns either: not an acquittal, not an uncited `INSUFFICIENT_EVIDENCE`,
 *      and no conversation whose conviction the span-claim check withheld for good. The second runs the whole of steps 4
 *      and 5; what it answers settles the case, and when it answers nothing the first answer stands. The caller sizes
 *      `lanes` to the cases it can pay for, and the live provider's health paces how many are open within it
 *      (`attorney-burst-pacer.ts`). No per-case step, turn or call cap exists; the pass ends at the caller's `signal`
 *      (its registered wall). Each case settles on its own: one still arguing or still waiting when the wall aborts
 *      is `unsettled.wall_exhausted`, one whose conversation, claim check or settlement throws is
 *      `faulted.lead_fault` (`host-review-fault.ts`: a host error is never a model abstain), and neither erases a
 *      sibling's already persisted verdict. A conviction or an acquittal waits, holding no lane, for the first reviews of
 *      its resource's other cases: when they cited lines it did not, or one convicted over the very lines it acquitted on, it
 *      earns one second review that is shown what all of them cited, and only then is it recorded
 *      (`sibling-policy-reopen.ts`). A conviction still waiting when the wall
 *      aborts is recorded as it was given. A case reviewed while the scan still
 *      ran takes that answer as its first review (`first-review.ts`);
 *   4. decodes the `submit_verdict` arguments fail closed, resolves every citation at the pinned intake commit
 *      (`git show <intakeHeadSha>:<path>`, universal lexical liveness);
 *   5. before a conviction settles, runs the port's fresh-context span-claim check (`span-claim-check.ts`) over ONLY the
 *      attorney's factual assertions, the masked lines of its cited spans and the probe JSON:
 *      a claim the evidence contradicts (any report that lists a contradiction, whatever its verdict) or does not establish
 *      goes back once, word for word, into the still open conversation, and the whole check runs again
 *      on the corrected call; a second such finding abstains (`span_claim_mismatch`, `span_claim_not_established`). An
 *      unreadable report is asked of the check again, never of the reviewer (`span_claim_decode_failed`). The mint
 *      requires its finding, so no conviction settles unchecked. An acquittal that rests on the repository's own policy
 *      text passes the same seam first (`policy-disclaimer-claim.ts`).
 * A sealed effect settles only through `verdict.ts` (`judged`, Tier 2). Every abstain is returned with its full detail
 * (advisory telemetry); nothing here writes `findings`, reaches the kernel, or changes a confirmed count or CI exit code.
 */
import type { NamedSecret } from '../../redact.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import type { StoredWitnessRef } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { inSlices } from '../../core/async/sliced-steps.ts'
import type { ReviewPacket, ReviewTimeline } from '../../observability/post-loop-review.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import type { ObservedDenialFact } from './case-file.ts'
import { EVERY_CASE_PAID, type CaseFunding } from './case-funding.ts'
import type { HostReviewFault, ReviewLimitEnd } from './host-review-fault.ts'
import { hostDrawOf, type HostRandomSource } from './host-draw.ts'
import type { PinnedRepo, SourceLiveness } from './span-attestor.ts'
import type {
  SpanClaimCheck,
  SpanClaimFinding,
  SpanClaimOutcome,
  SpanClaimReview,
} from './span-claim-check.ts'
import {
  decodeSubmitVerdict,
  SUBMIT_VERDICT_TOOL_NAME,
  submitVerdictRejectionText,
  type SubmitVerdictToolSchema,
  type VerdictOffer,
} from './submit-verdict.ts'
import type { LabelPermutation } from './reviewer-reply.ts'
import type {
  CommittedSpanCoord,
  SymmetricSiblingSpanPool,
  WithholdsPriorJudgment,
} from './blindness.ts'
import { sealAcquittal } from './acquittal-cache.ts'
import { convictionKeyOf, type ConvictionKey } from './conviction-cache.ts'
import {
  createRootCauses,
  disclosureRootCauseOf,
  type RootCauses,
  type RootCauseStanding,
  type StandingRootCause,
} from './disclosure-root-cause.ts'
import type { EffectClaim } from './sealed-effect-claims.ts'
import type { JudgedAssessment } from './verdict.ts'
import type { RunAuthority } from './state-pollution.ts'
import type { SealedEffectSource } from './thin-wire-effect.ts'
import {
  isDecided,
  sameResourceSiblingsOf,
  settleWaveOne,
  settleWaveTwo,
  type CaseRoute,
  type SettledTier2Outcome,
  type WaveOneReviewOutcome,
} from './sibling-policy-reopen.ts'
import type { ReviewQuestion } from './verdict-facts-shared.ts'
import {
  createAttorneyBurstPacer,
  type BurstTelemetry,
  type ProviderStrainFeed,
} from './attorney-burst-pacer.ts'
import {
  leadFaulted,
  NOT_PAID,
  outcomeKey,
  reviewEndOf,
  settlementFaulted,
  WALL_EXHAUSTED,
  type AbstainedOutcome,
  type LeadAbstention,
  type LeadFault,
  type LeadJudgedOutcome,
} from './attorney-outcomes.ts'
import { adjudicate, adjudicateReopened, type ReviewTally } from './attorney-conversation.ts'
import {
  assessedReviewOf,
  NO_FIRST_REVIEWS,
  resumeFirstReview,
  type EarlyFirstReview,
  type FirstReviews,
} from './first-review.ts'
import { briefOfCase, prepareInSteps, type PreparedPass } from './prepared-pass.ts'
import type { ExchangeReadSink, OmittedExchangeCatalog } from './omitted-exchange-tools.ts'
import type { PriorExchangeBody } from './prior-exchange-bodies.ts'
import { packetOf } from './review-packet.ts'
import { reviewPlanOf } from './review-plan.ts'
import type {
  ReviewIntake,
  SealedEffectCase,
  SettledChoices,
  SourceReviewFactsOfRun,
} from './unified-intake.ts'

export { briefOfCase, witnessesOf } from './prepared-pass.ts'
export type { AbstainedOutcome, LeadAbstention, LeadJudgedOutcome } from './attorney-outcomes.ts'

/**
 * The attorney's ENTIRE input: the shared system prompt, the case file with the files it names, and this call's verdict tool. The
 * `VerdictOffer` half (label order, fact scope, decoded operation) is what the decoder checks the call against. No field
 * can carry what an earlier judge or worker said about the lead (`WithholdsPriorJudgment`).
 */
export interface AttorneyBrief
  extends VerdictOffer, OmittedExchangeCatalog, WithholdsPriorJudgment {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  /** The recorded bodies the case file names by path, put on the pass's shared plane before the conversation opens. */
  readonly priorBodies: readonly PriorExchangeBody[]
  readonly verdictTool: SubmitVerdictToolSchema
}

/** One attorney conversation's end: the raw `submit_verdict` arguments, why the model gave none, the pass wall, or the host's error. */
export type AttorneyInvocation =
  | { readonly kind: 'submitted'; readonly args: unknown }
  | { readonly kind: 'no_verdict'; readonly detail: string }
  | ReviewLimitEnd
  | HostReviewFault

/**
 * One `submit_verdict` tool call checked inside an attorney conversation with the SAME decoder `judge` settles with:
 * `accepted` ends the conversation; `rejected` carries the tool-result text naming the invalid field (the model may
 * resubmit within the pass's existing wall) and the invocation the conversation settles with if it never does.
 */
export type SubmitVerdictCall =
  | { readonly kind: 'accepted'; readonly invocation: AttorneyInvocation }
  | {
      readonly kind: 'rejected'
      readonly toolResult: string
      readonly invocation: AttorneyInvocation
    }

export function checkSubmitVerdictCall(
  brief: AttorneyBrief,
  rawArguments: string,
): SubmitVerdictCall {
  let args: unknown
  try {
    args = JSON.parse(rawArguments)
  } catch (err) {
    const detail = `${SUBMIT_VERDICT_TOOL_NAME} arguments: ${(err as Error).message}`
    return {
      kind: 'rejected',
      toolResult: `${detail}. Send the arguments as one JSON object and call ${SUBMIT_VERDICT_TOOL_NAME} again.`,
      invocation: { kind: 'no_verdict', detail },
    }
  }
  const parse = decodeSubmitVerdict(args, brief)
  return parse.kind === 'parsed'
    ? { kind: 'accepted', invocation: { kind: 'submitted', args } }
    : {
        kind: 'rejected',
        toolResult: submitVerdictRejectionText(parse, brief),
        invocation: { kind: 'submitted', args },
      }
}

/**
 * Asked once a conversation has a decodable verdict and before it ends: the text that sends the verdict back into the same
 * conversation, or `null` when the conversation may end with it. A conversation sends back at most one conviction with a
 * contradicted or unestablished claim and one well-cited `INSUFFICIENT_EVIDENCE`.
 */
export type VerdictCorrection = (args: unknown) => Promise<string | null>

/**
 * The injected attorney: every `argue` call is one fresh, isolated conversation. One that ends without asking `correctionOf`
 * is checked all the same after it ended, and then nothing is sent back. `spanClaims` is the fresh-context
 * check every would-be conviction passes (an offline replay injects its own explicit one). `exchangeRead` is told of each omitted
 * exchange the conversation reads, before the verdict that may rest on it.
 */
export interface AttorneyPort {
  readonly argue: (
    brief: AttorneyBrief,
    signal: AbortSignal,
    correctionOf: VerdictCorrection,
    exchangeRead: ExchangeReadSink,
  ) => Promise<AttorneyInvocation>
  readonly spanClaims: SpanClaimCheck
}

/** What the run left besides its leads, and the root causes the convictions of its earlier closes stand for. */
export interface PassSourceFacts extends SourceReviewFactsOfRun {
  readonly rootCauses: readonly StandingRootCause[]
}

export interface Tier2JudgedPass {
  readonly repo: PinnedRepo
  readonly leads: readonly StoredVerificationLead[]
  /**
   * The capsule of one of the lead's witnesses, or `null` when it cannot be read back (fail closed). Asked once per
   * witness, the lead's own first, and never after the first conversation opens.
   */
  readonly snapshotOf: (
    lead: StoredVerificationLead,
    witness: StoredWitnessRef,
  ) => KernelInputSnapshotV1 | null
  /**
   * Host-recorded denials on the lead's origin (sibling routes only, never the lead's own operation): a persona
   * refused 401/403 an object another persona was served 2xx on the same route template. `[]` when none.
   */
  readonly observedDenialsOf: (lead: StoredVerificationLead) => readonly ObservedDenialFact[]
  /** The leads the plan already settled (empty: none): read while the briefs are built, never after. */
  readonly settledChoices: SettledChoices
  /** What the run left besides its leads, and what its earlier closes decided. */
  readonly source: PassSourceFacts
  /** The run's DB / OS sensor facts (`wire_only`: none bound). */
  readonly effects: SealedEffectSource
  /** The run's own authority changes, which every witness is settled under (`NO_RUN_AUTHORITY`: no run is recorded). */
  readonly authority: RunAuthority
  /** `key`: what a later close knows this conviction by. One whose `standing` is `folded` adds no row: another's stands for it. */
  readonly record: (
    lead: StoredVerificationLead,
    verdict: JudgedAssessment,
    key: ConvictionKey,
    claims: readonly EffectClaim[],
    standing: RootCauseStanding,
  ) => void
  /** Told of every abstain as its case settles, so an acquittal outlives a crash later in the pass. */
  readonly onAbstain: (abstained: AbstainedOutcome) => void
  /** Told what the pass planned and how each review went; it changes neither. */
  readonly timeline: ReviewTimeline
  readonly attorney: AttorneyPort
  readonly liveness: SourceLiveness
  readonly random: HostRandomSource
  readonly secrets: readonly NamedSecret[]
  /** The conversations the budget pays for at once; further leads wait, none is dropped. */
  readonly lanes: number
  /** The live provider's fault episodes, which narrow the pass within `lanes`. */
  readonly onProviderStrain: ProviderStrainFeed
  /** Aborts at the run's registered `maxDurationMs` wall (or the run's own abort). */
  readonly signal: AbortSignal
}

export interface Tier2JudgedSummary {
  /** Every case the intake decided (stored leads and board leads). */
  readonly leads: number
  readonly judged: number
  /** Leads still arguing when the pass signal aborted (their late verdicts are never persisted). */
  readonly wallExhausted: number
  /** Leads the budget had no money left to judge. */
  readonly notPaid: number
  /** Leads whose review or settlement threw (e.g. a store fault); siblings settle and persist independently. */
  readonly faulted: number
  /**
   * The host errors behind the `faulted` reviews (one whose settlement threw has none), and those that ended a retry
   * whose first answer stands.
   */
  readonly hostFaults: readonly HostReviewFault[]
  /** Every `faulted` lead with the step that threw, a settlement included. */
  readonly faultedLeads: readonly LeadFault[]
  readonly outcomes: Readonly<Record<string, number>>
  /** Every sealed effect that settled `abstain` before the wall, with its full detail (advisory telemetry). */
  readonly abstentions: readonly LeadAbstention[]
  /** The stored leads excluded because the host sealed no live effect for them (a board post is only in `outcomes`). */
  readonly sourceOnly: readonly string[]
  /** Reviews opened, and the most open at once (never above `lanes`; a retry runs in its review's own lane). */
  readonly argued: number
  /** Lead witnesses read back and settled on their recorded wire. */
  readonly witnessesSettled: number
  /** Observed denials shown, summed over every case file built. */
  readonly observedDenialCount: number
  /** Actor identity reads shown, summed over every case file built. */
  readonly actorIdentityCount: number
  /** Owner identity reads shown, summed over every case file built. */
  readonly ownerIdentityCount: number
  /** Grants only a round's window tied to its probe, shown to a reviewer. */
  readonly suspectedGrantCount: number
  readonly peakSandboxes: number
  /** How the provider's health paced the pass. */
  readonly burst: BurstTelemetry
  /** What the fresh-context span-claim check reported on would-be convictions and on the policy text or ceiling an acquittal rests on. */
  readonly spanClaims: Readonly<Record<SpanClaimFinding['kind'], number>>
  /** Convictions with a contradicted or unestablished claim that went back to their reviewer (at most one per review). */
  readonly spanClaimsSentBack: number
  /** Well-cited `INSUFFICIENT_EVIDENCE` verdicts asked which fact is missing (at most one per conversation). */
  readonly insufficientClarified: number
  /** Reviews that opened their one fresh conversation because the first still ended there. */
  readonly insufficientRetried: number
  /** Cases reviewed a second time: their siblings' first reviews cited lines theirs did not, or a sibling fact was added. */
  readonly siblingReopened: number
  /** Sealed cases per effect kind; `db_row`: those a DB sensor attested. */
  readonly effects: {
    readonly state_delta: number
    readonly disclosure: number
    /** Writes after which a principal they had refused was served (`authority-gain.ts`). */
    readonly authority_gain: number
    /** Writes with whose value a fresh session signed in to another principal's account (`credential-takeover-effect.ts`). */
    readonly credential_takeover: number
    /** Issued credentials that opened another principal's data in a later read (`minted-reach-effect.ts`). */
    readonly minted_credential_reach: number
    /** Stored scripts the host saw run in another user's browser. */
    readonly stored_sink_execution: number
    /** The disclosures that rest on `admin_equals_member_identical_body` alone. */
    readonly admin_equals_member_identical_body: number
    readonly db_row: number
    /** The disclosures whose counterparty mint only the raw bytes show (`opaque-mint-carrier.ts`). */
    readonly opaque_bytes: number
    /** The disclosures that left by a mail or webhook the probe caused (`delivery-attribution.ts`). */
    readonly sealed_delivery: number
  }
}

/** One sealed effect with its brief built, ready for its conversation. */
export type BriefedCase = ReviewPacket & {
  readonly brief: AttorneyBrief
  /** The intake decision behind the case. */
  readonly entry: Extract<ReviewIntake, { readonly kind: 'review' }>
  /** What the span-claim check compares a conviction with (never part of the brief itself). */
  readonly review: SpanClaimReview
  readonly lead: StoredVerificationLead
  readonly route: CaseRoute
  readonly question: ReviewQuestion
  /** The keys of the sibling facts its case file shows (its acquittal key covers them). */
  readonly shownDenials: readonly string[]
  /** The keys of its identity reads alone: a first review's conviction is argued again only when one is added. */
  readonly shownIdentityKeys: readonly string[]
  /** How many observed denials and identity reads the case file shows. */
  readonly shown: {
    readonly denials: number
    readonly identityReads: number
    readonly ownerReads: number
    readonly suspectedGrants: number
  }
  readonly effect: SealedEffectCase['effect']
  readonly bearing: SealedEffectCase['bearing']
}

/** A pass under way, with the root causes its convictions stand for. */
type OpenPass = Tier2JudgedPass & { readonly rootCauses: RootCauses }

/**
 * Record what a case settled on. After the wall only a conviction is: whoever settles one here had its answer in time (a late
 * one is no answer, `assessedReviewOf`). An acquittal stays unsettled, so a resumed run asks again.
 */
const settle = (
  pass: OpenPass,
  reviewed: BriefedCase,
  settled: SettledTier2Outcome,
): LeadJudgedOutcome =>
  pass.signal.aborted && settled.review.verdict.tier !== 'judged'
    ? WALL_EXHAUSTED
    : recordSettled(pass, reviewed, settled)

/** The one caller of `record`, and of `onAbstain` for an argued case. */
function recordSettled(
  pass: OpenPass,
  { lead, shown, entry, brief }: BriefedCase,
  settled: SettledTier2Outcome,
): LeadJudgedOutcome {
  const { verdict, reply, retrievedExchangeIds } = settled.review
  switch (verdict.tier) {
    case 'abstain': {
      const outcome: AbstainedOutcome = {
        kind: 'abstain',
        abstention: {
          lead,
          assessment: verdict,
          reply,
          observedDenialCount: shown.denials,
          omittedExchangeCount: brief.omittedCount,
          retrievedExchangeIds,
          acquittalKey: sealAcquittal(pass.repo.intakeHeadSha, entry, settled),
        },
      }
      pass.onAbstain(outcome)
      return outcome
    }
    case 'judged': {
      const rootCause = disclosureRootCauseOf(entry, verdict, reply?.citations ?? [])
      const standing = pass.rootCauses.standingOf(rootCause, lead)
      const key = convictionKeyOf(pass.repo.intakeHeadSha, entry)
      pass.record(lead, verdict, key, entry.claims, standing)
      if (standing.kind === 'folded')
        return { kind: 'same_root_cause', reviewedAs: standing.reviewedAs }
      pass.rootCauses.recorded(rootCause, lead)
      return { kind: 'judged' }
    }
    default:
      return assertNever(verdict, 'Tier2Assessment')
  }
}

/** A conviction or an acquittal waiting for its siblings' first reviews. */
interface HeldWaveOne {
  readonly kind: 'held'
  readonly first: WaveOneReviewOutcome
  /** The case as its reviewer was shown it: what its answer is recorded on. */
  readonly reviewed: BriefedCase
  /** The case shows a sibling fact now that its reviewer never saw. */
  readonly factsAdded: boolean
  /** An early review already answered this lead, and the pass argued it again: this answer is its second. */
  readonly alreadyReopened: boolean
}

/** A first review as its siblings see it: the lines it cited, and its case settled or still held. */
type WaveOneEnd = { readonly inspected: readonly CommittedSpanCoord[] } & (
  | { readonly kind: 'settled'; readonly outcome: LeadJudgedOutcome }
  | HeldWaveOne
)

/** The run's wall ended the review first. */
const CUT: WaveOneEnd = { kind: 'settled', outcome: WALL_EXHAUSTED, inspected: [] }
const UNPAID: WaveOneEnd = { kind: 'settled', outcome: NOT_PAID, inspected: [] }

/** What an answered first review leaves. A decided one its resource may still reopen is held; every other settles at once. */
function waveOneEndOf(
  pass: OpenPass,
  reviewed: BriefedCase,
  review: WaveOneReviewOutcome['review'],
  {
    hasSiblings,
    ...seen
  }: { readonly hasSiblings: boolean } & Pick<HeldWaveOne, 'factsAdded' | 'alreadyReopened'>,
): WaveOneEnd {
  const { inspected } = review
  const first: WaveOneReviewOutcome = { kind: 'wave_one', review }
  if ((hasSiblings || seen.factsAdded) && isDecided(first))
    return { kind: 'held', first, reviewed, ...seen, inspected }
  const alone = settleWaveOne(first, [])
  // Alone, a review read all there is to pool.
  if (alone.kind === 'reopen') throw new Error('A review without siblings was reopened.')
  return { kind: 'settled', outcome: settle(pass, reviewed, alone), inspected }
}

/** The first review of one case in this pass. */
async function waveOneOf(
  pass: OpenPass,
  sealed: BriefedCase,
  siblings: { readonly hasSiblings: boolean; readonly alreadyReopened: boolean },
  tally: ReviewTally,
): Promise<WaveOneEnd> {
  const review = assessedReviewOf(pass, sealed, await adjudicate(pass, sealed, tally), tally)
  return review.kind === 'unassessed'
    ? { kind: 'settled', outcome: review.outcome, inspected: [] }
    : waveOneEndOf(pass, sealed, review, { ...siblings, factsAdded: false })
}

/** The case of a second review: the same evidence on a fresh label order, beside the pooled locations. */
function reopenedCaseOf(
  sealed: BriefedCase,
  labels: LabelPermutation,
  siblingSpans: SymmetricSiblingSpanPool,
): BriefedCase {
  const { case: first } = sealed.entry
  const doc = { ...first.doc, siblingSpans }
  const brief = briefOfCase({ ...first, doc }, { leadId: sealed.leadId, labels })
  return { ...sealed, ...packetOf(brief), brief }
}

/** The second review of a held case, and what the case settles on. A host fault never erases the first answer. */
async function waveTwoOf(
  pass: OpenPass,
  reopened: BriefedCase,
  first: WaveOneReviewOutcome,
  tally: ReviewTally,
): Promise<LeadJudgedOutcome> {
  const end = await adjudicateReopened(pass, reopened, tally)
  // The wall already settled the held case on its first answer (`settleCut`).
  if (pass.signal.aborted) return WALL_EXHAUSTED
  const second = assessedReviewOf(pass, reopened, end, tally)
  return settle(pass, reopened, settleWaveTwo(first, second.kind === 'assessed' ? second : null))
}

/**
 * What the wall leaves of a held case. Its conviction was given in time and stands, as an unanswered second review leaves
 * it; an acquittal stays unsettled, so a resumed run asks again.
 */
const settleCut = (pass: OpenPass, { first, reviewed }: HeldWaveOne): LeadJudgedOutcome =>
  first.review.verdict.tier === 'judged'
    ? recordSettled(pass, reviewed, settleWaveTwo(first, null))
    : WALL_EXHAUSTED

/** The stored leads the intake excluded as unwitnessed, in lead order. */
function unwitnessedLeadsOf(
  { leads }: Pick<Tier2JudgedPass, 'leads'>,
  intake: readonly ReviewIntake[],
): readonly string[] {
  const stored = new Set(leads.map(l => l.id))
  return intake.flatMap(e =>
    e.kind === 'excluded' && e.reason === 'unwitnessed_source_only' && stored.has(e.sourceLeadRef)
      ? [e.sourceLeadRef]
      : [],
  )
}

/**
 * Argue every case, paced within `lanes`, each settling on its own. A case `firstReviews` already answered on the same
 * evidence takes that answer as its first review and opens no conversation for it.
 */
export async function runTier2JudgedPass(
  planned: Tier2JudgedPass,
  firstReviews: FirstReviews = NO_FIRST_REVIEWS,
  /** Every brief is built, no conversation of the pass is open yet: nothing reads the recorded evidence from here on. */
  onBriefed: () => void = () => undefined,
  funding: CaseFunding = EVERY_CASE_PAID,
): Promise<Tier2JudgedSummary> {
  const pass: OpenPass = { ...planned, rootCauses: createRootCauses(planned.source.rootCauses) }
  const { timeline } = pass
  const early = new Map<BriefedCase, EarlyFirstReview>()
  /** The packet the timeline knows a case by: the one its first reviewer read. */
  const shownAs = (c: BriefedCase): BriefedCase => early.get(c)?.sealed ?? c
  function* planCases(): Generator<void, PreparedPass> {
    const prepared = yield* prepareInSteps(pass, hostDrawOf(pass.random), settlementFaulted)
    for (const c of prepared.briefed) {
      const claimed = firstReviews.claim(c)
      if (claimed !== null) early.set(c, claimed)
    }
    return prepared
  }
  const { intake, decided, briefed, reopenLabels, witnessesSettled } = await timeline.planning(
    () => inSlices(planCases()),
    prepared =>
      reviewPlanOf(
        pass,
        prepared.intake,
        prepared.briefed.map(c => ({ ...shownAs(c), entry: c.entry })),
      ),
  )
  firstReviews.releaseUnclaimed()
  onBriefed()
  for (const o of decided) if (o.kind === 'abstain') pass.onAbstain(o)
  const siblings = sameResourceSiblingsOf(briefed)
  let onAbort = (): void => undefined
  const aborted = new Promise<typeof CUT>(resolve => {
    onAbort = () => resolve(CUT)
    if (pass.signal.aborted) onAbort()
    else pass.signal.addEventListener('abort', onAbort, { once: true })
  })
  let argued = 0
  const pacer = createAttorneyBurstPacer({
    affordable: pass.lanes,
    onProviderStrain: pass.onProviderStrain,
    signal: pass.signal,
  })
  const checked: SpanClaimOutcome[] = []
  let spanClaimsSentBack = 0
  let insufficientClarified = 0
  let insufficientRetried = 0
  let siblingReopened = 0
  const tally: ReviewTally = {
    checked: outcome => void checked.push(outcome),
    sentBack: () => void (spanClaimsSentBack += 1),
    clarified: () => void (insufficientClarified += 1),
    retried: () => void (insufficientRetried += 1),
  }
  /** One paid conversation in a lane of its own, both given back before anything waits on another case. */
  const inSandbox = async (
    c: BriefedCase,
    position: number,
    run: () => Promise<WaveOneEnd>,
  ): Promise<WaveOneEnd> => {
    const paid = await funding.ask(c, position, pass.signal)
    if (paid !== 'paid') return paid === 'not_paid' ? UNPAID : CUT
    if (!(await pacer.admit(position))) {
      funding.ended(c)
      return CUT
    }
    let end: WaveOneEnd = CUT
    try {
      end = await Promise.race([run(), aborted])
    } catch (error) {
      timeline.threw(c, error)
      end = { kind: 'settled', outcome: settlementFaulted(c.leadId, error), inspected: [] }
    } finally {
      const unfinished =
        end.kind === 'settled' &&
        (end.outcome.kind === 'faulted' || end.outcome.kind === 'unsettled')
      pacer.release(unfinished ? 'neutral' : 'healthy')
      funding.ended(c)
    }
    return end
  }
  const hasSiblings = (c: BriefedCase): boolean => (siblings.get(c) ?? []).length > 0
  const argue = (
    c: BriefedCase,
    position: number,
    alreadyReopened: boolean,
    open: () => void,
  ): Promise<WaveOneEnd> =>
    inSandbox(c, position, () => {
      open()
      argued += 1
      return waveOneOf(pass, c, { hasSiblings: hasSiblings(c), alreadyReopened }, tally)
    })
  /** The first review of a case, or the early one it already had. An early one still open keeps the lane it has. */
  const waveOne = async (c: BriefedCase, position: number): Promise<WaveOneEnd> => {
    const known = early.get(c)
    if (known === undefined) return argue(c, position, false, () => timeline.opened(c))
    const { sealed } = known
    const ended = await Promise.race([known.ended, aborted])
    if (ended !== null && 'kind' in ended) return ended
    if (ended !== null) {
      const resumed = resumeFirstReview(pass, c, sealed, ended, tally)
      if (resumed.kind === 'stands') {
        argued += 1
        ended.countInto(tally)
        const { review, factsAdded } = resumed
        try {
          return waveOneEndOf(pass, sealed, review, {
            hasSiblings: hasSiblings(c),
            factsAdded,
            alreadyReopened: false,
          })
        } catch (error) {
          timeline.threw(sealed, error)
          return { kind: 'settled', outcome: settlementFaulted(c.leadId, error), inspected: [] }
        }
      }
    }
    // A review that was cut or failed answered nothing, so this one is still the first answer.
    return argue(c, position, ended !== null, () =>
      timeline.reopened(sealed, { ...packetOf(c.brief), caseFile: c.brief.caseFile }),
    )
  }
  /** Settle a held case once every first review of its resource ended; a second review queues behind all first ones. */
  const resolveHeld = async (
    c: BriefedCase,
    position: number,
    labels: LabelPermutation,
    held: HeldWaveOne,
    firstEnds: ReadonlyMap<BriefedCase, Promise<WaveOneEnd>>,
  ): Promise<LeadJudgedOutcome> => {
    const { first, reviewed, factsAdded, alreadyReopened } = held
    /** Settled on its first review. */
    const settledBy = (settleFirst: () => LeadJudgedOutcome): LeadJudgedOutcome => {
      try {
        return settleFirst()
      } catch (error) {
        timeline.threw(shownAs(c), error)
        return settlementFaulted(c.leadId, error)
      }
    }
    const ends = await Promise.all((siblings.get(c) ?? []).flatMap(s => firstEnds.get(s) ?? []))
    if (pass.signal.aborted) return settledBy(() => settleCut(pass, held))
    const settled = settleWaveOne(first, ends, factsAdded)
    if (settled.kind === 'settled') return settledBy(() => settle(pass, reviewed, settled))
    // A conviction that already is the lead's second answer stands: no lead is argued a third time to undo one.
    if (alreadyReopened && first.review.verdict.tier === 'judged')
      return settledBy(() => settle(pass, reviewed, settleWaveTwo(first, null)))
    const reopened = reopenedCaseOf(c, labels, settled.pool)
    const end = await inSandbox(reopened, briefed.length + position, async () => {
      siblingReopened += 1
      timeline.reopened(shownAs(c), {
        ...packetOf(reopened.brief),
        caseFile: reopened.brief.caseFile,
      })
      const outcome = await waveTwoOf(pass, reopened, first, tally)
      return { kind: 'settled', outcome, inspected: [] }
    })
    // Nobody answered the second review: the first one stands.
    if (end === UNPAID) return settledBy(() => settle(pass, reviewed, settleWaveTwo(first, null)))
    // A second review settles its case (only a first one is ever held), unless the wall cut it.
    return end.kind === 'settled' && end.outcome.kind !== 'unsettled'
      ? end.outcome
      : settledBy(() => settleCut(pass, held))
  }
  let settled: LeadJudgedOutcome[]
  try {
    // The most serious first, else in intake order; an abort opens no further case. A case never rejects.
    const ranked = [...briefed].sort((a, b) => funding.seriousnessOf(b) - funding.seriousnessOf(a))
    const positionOf = new Map(ranked.map((c, position) => [c, position]))
    const firstEnds = new Map(ranked.map((c, position) => [c, waveOne(c, position)]))
    const settleCase = async (c: BriefedCase, index: number): Promise<LeadJudgedOutcome> => {
      const end = await firstEnds.get(c)!
      const outcome =
        end.kind === 'held'
          ? await resolveHeld(c, positionOf.get(c)!, reopenLabels[index]!, end, firstEnds)
          : end.outcome
      timeline.settled(shownAs(c), reviewEndOf(outcome, pass.signal))
      return outcome
    }
    settled = [...decided, ...(await Promise.all(briefed.map(settleCase)))]
  } finally {
    pacer.dispose()
    pass.signal.removeEventListener('abort', onAbort)
  }
  const burst = pacer.telemetry()
  const outcomes = new Map<string, number>()
  for (const o of settled) outcomes.set(outcomeKey(o), (outcomes.get(outcomeKey(o)) ?? 0) + 1)
  const effectCount = (hit: (e: SealedEffectCase['effect']) => boolean): number =>
    briefed.filter(c => hit(c.effect)).length
  const claimsOf = (kind: SpanClaimFinding['kind']): number =>
    checked.filter(f => f.kind === kind).length
  const countOf = (kind: LeadJudgedOutcome['kind']): number =>
    settled.filter(o => o.kind === kind).length
  const unsettledBy = (reason: Extract<LeadJudgedOutcome, { kind: 'unsettled' }>['reason']) =>
    settled.filter(o => o.kind === 'unsettled' && o.reason === reason).length
  return {
    leads: settled.length,
    judged: countOf('judged'),
    wallExhausted: unsettledBy('wall_exhausted'),
    notPaid: unsettledBy('not_paid'),
    faulted: countOf('faulted'),
    hostFaults: checked.flatMap(f => (f.kind === 'host_fault' ? [f] : [])),
    faultedLeads: settled.flatMap(o => (o.kind === 'faulted' ? [o.fault] : [])),
    outcomes: Object.fromEntries(outcomes),
    abstentions: settled.flatMap(o => (o.kind === 'abstain' ? [o.abstention] : [])),
    sourceOnly: unwitnessedLeadsOf(pass, intake),
    argued,
    witnessesSettled,
    observedDenialCount: briefed.reduce((n, c) => n + c.shown.denials, 0),
    actorIdentityCount: briefed.reduce((n, c) => n + c.shown.identityReads, 0),
    ownerIdentityCount: briefed.reduce((n, c) => n + c.shown.ownerReads, 0),
    suspectedGrantCount: briefed.reduce((n, c) => n + c.shown.suspectedGrants, 0),
    peakSandboxes: burst.peakInFlight,
    burst,
    spanClaims: {
      consistent: claimsOf('consistent'),
      contradicted: claimsOf('contradicted'),
      not_established: claimsOf('not_established'),
      decode_failed: claimsOf('decode_failed'),
    },
    spanClaimsSentBack,
    insufficientClarified,
    insufficientRetried,
    siblingReopened,
    effects: {
      state_delta: effectCount(e => e.kind === 'state_delta'),
      disclosure: effectCount(e => e.kind === 'disclosure'),
      authority_gain: effectCount(e => e.kind === 'authority_gain'),
      credential_takeover: effectCount(e => e.kind === 'credential_takeover'),
      minted_credential_reach: effectCount(e => e.kind === 'minted_credential_reach'),
      stored_sink_execution: effectCount(e => e.kind === 'stored_sink_execution'),
      admin_equals_member_identical_body: effectCount(
        e => e.kind === 'disclosure' && e.bearing.kind === 'two_role_identical_body',
      ),
      db_row: effectCount(e => e.kind === 'state_delta' && e.plane === 'db_row'),
      opaque_bytes: effectCount(e => e.kind === 'disclosure' && e.carrier.kind === 'opaque_bytes'),
      sealed_delivery: effectCount(
        e => e.kind === 'disclosure' && e.carrier.kind === 'sealed_delivery',
      ),
    },
  }
}
