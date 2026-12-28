/**
 * The ONE post-loop review pass over a run's open `verification_leads`, pure over its ports (the live run close and the
 * offline replays drive the SAME function; only the `AttorneyPort` differs).
 *
 * Per case, the host:
 *   1. decides at `$0` what review it earns (`unified-intake.ts`): a sealed LIVE effect is argued here; a vetoed lead, one
 *      no live effect was sealed for (a board post included), and one an earlier close of the run acquitted on the same
 *      evidence (`acquittal-cache.ts`) are not;
 *   2. projects the blinded case file from the ONE witness picked by host wire facts (an endpoint whose witness settled
 *      `abstain.label_intentionally_open` is never re-argued on another draw) and draws
 *      the per-call `submit_verdict` label permutation (`host-draw.ts`);
 *   3. hands the brief to ONE attorney conversation, and to at most one more, fresh and isolated, under one narrow
 *      rule: the first ended `label_insufficient_evidence` although it cited both an `unguarded_path` and a
 *      `restriction`, even after it was asked once, in the conversation, which fact is missing (`insufficient-
 *      evidence-followup.ts`). No other end earns either: not an acquittal, not an uncited `INSUFFICIENT_EVIDENCE`,
 *      and no conversation whose conviction the span-claim check refuted or sent back. The second runs the whole of steps 4
 *      and 5; what it answers settles the case, and when it answers nothing the first answer stands. The caller sizes
 *      `lanes` to the cases it can pay for, and the live provider's health paces how many are open within it
 *      (`attorney-burst-pacer.ts`). No per-case step, turn or call cap exists; the pass ends at the caller's `signal`
 *      (its registered wall). Each case settles on its own: one still arguing or still waiting when the wall aborts
 *      is `unsettled.wall_exhausted`, one whose conversation, claim check or settlement throws is
 *      `faulted.lead_fault` (`host-review-fault.ts`: a host error is never a model abstain), and neither erases a
 *      sibling's already persisted verdict. An acquittal alone waits, holding no lane, for the first reviews of its
 *      resource's other cases: when they cited lines it did not, it earns one second review that is shown what all of them
 *      cited, and only then is it recorded and sealed (`sibling-policy-reopen.ts`);
 *   4. decodes the `submit_verdict` arguments fail closed, resolves every citation at the pinned intake commit
 *      (`git show <intakeHeadSha>:<path>`, universal lexical liveness);
 *   5. before a conviction settles, runs the port's fresh-context span-claim check (`span-claim-check.ts`) over ONLY the
 *      attorney's factual assertions, the masked lines of its cited spans and the probe JSON:
 *      a report that contradicts itself abstains at once (`span_claim_self_inconsistent`). A claim the evidence contradicts
 *      or does not establish goes back once, word for word, into the still open conversation, and the whole check runs again
 *      on the corrected call; a second such finding abstains (`span_claim_mismatch`, `span_claim_not_established`). An
 *      unreadable report is asked of the check once more, never of the reviewer (`span_claim_decode_failed`). The mint
 *      requires its finding, so no conviction settles unchecked.
 * A sealed effect settles only through `verdict.ts` (`judged`, Tier 2). Every abstain is returned with its full detail
 * (advisory telemetry); nothing here writes `findings`, reaches the kernel, or changes a confirmed count or CI exit code.
 */
import type { NamedSecret } from '../../redact.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { alternateWitnessRefsOf, ownWitnessRefOf, type StoredWitnessRef } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { ReviewPacket, ReviewTimeline } from '../../observability/post-loop-review.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import {
  defenseAttorneySystemPromptOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from './case-file.ts'
import type { HostReviewFault, ReviewWallEnd } from './host-review-fault.ts'
import { hostDrawOf, shuffled, type HostDraw, type HostRandomSource } from './host-draw.ts'
import type { PinnedRepo, SourceLiveness } from './span-attestor.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheck,
  type SpanClaimFinding,
  type SpanClaimOutcome,
  type SpanClaimReview,
} from './span-claim-check.ts'
import {
  decodeSubmitVerdict,
  SUBMIT_VERDICT_TOOL_NAME,
  submitVerdictRejectionText,
  submitVerdictTool,
  type SubmitVerdictToolSchema,
  type VerdictOffer,
} from './submit-verdict.ts'
import { DEFENSE_ATTORNEY_LABELS, type LabelPermutation } from './reviewer-reply.ts'
import type {
  CommittedSpanCoord,
  SymmetricSiblingSpanPool,
  WithholdsPriorJudgment,
} from './blindness.ts'
import { sealAcquittal, withoutAcquitted } from './acquittal-cache.ts'
import {
  settleTier2Assessment,
  thinWireGapOf,
  type AbstainAssessment,
  type JudgedAssessment,
} from './verdict.ts'
import type { RunAuthority } from './state-pollution.ts'
import type { SealedEffectSource, ThinWireSettlement } from './thin-wire-effect.ts'
import {
  inspectedSpansOf,
  isAcquittal,
  sameResourceSiblingsOf,
  settleWaveOne,
  settleWaveTwo,
  type AssessedReview,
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
  outcomeKey,
  reviewEndOf,
  settlementFaulted,
  WALL_EXHAUSTED,
  type AbstainedOutcome,
  type LeadAbstention,
  type LeadFault,
  type LeadJudgedOutcome,
} from './attorney-outcomes.ts'
import {
  adjudicate,
  adjudicateReopened,
  type Adjudication,
  type ReviewTally,
} from './attorney-conversation.ts'
import { priorExchangeBodiesOf, type PriorExchangeBody } from './prior-exchange-bodies.ts'
import { packetOf, sha256Of } from './review-packet.ts'
import { reviewPlanOf } from './review-plan.ts'
import {
  exclusionDetailOf,
  selectUnifiedReviewCandidates,
  type LeadWitness,
  type LeadWitnesses,
  type SealedEffectCase,
  type SettledChoices,
  type ReviewIntake,
  type SourceReviewFactsOfRun,
} from './unified-intake.ts'

export type { AbstainedOutcome, LeadAbstention, LeadJudgedOutcome } from './attorney-outcomes.ts'

/**
 * The attorney's ENTIRE input: the shared system prompt, the case file with the files it names, and this call's verdict tool. The
 * `VerdictOffer` half (label order, fact scope, decoded operation) is what the decoder checks the call against. No field
 * can carry what an earlier judge or worker said about the lead (`WithholdsPriorJudgment`).
 */
export interface AttorneyBrief extends VerdictOffer, WithholdsPriorJudgment {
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
  | ReviewWallEnd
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
 * check every would-be conviction passes (an offline replay injects its own explicit one).
 */
export interface AttorneyPort {
  readonly argue: (
    brief: AttorneyBrief,
    signal: AbortSignal,
    correctionOf: VerdictCorrection,
  ) => Promise<AttorneyInvocation>
  readonly spanClaims: SpanClaimCheck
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
  /** What the run left besides its leads, and the acquittals of its earlier closes. */
  readonly source: SourceReviewFactsOfRun
  /** The run's DB / OS sensor facts (`wire_only`: none bound). */
  readonly effects: SealedEffectSource
  /** The run's own authority changes, which every witness is settled under (`NO_RUN_AUTHORITY`: no run is recorded). */
  readonly authority: RunAuthority
  readonly record: (lead: StoredVerificationLead, verdict: JudgedAssessment) => void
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
  /** The pass settles sealed effects alone: no Tier 3 row or source-only abstain comes from it. */
  readonly sourceEvidenced: 0
  /** Leads still arguing when the pass signal aborted (their late verdicts are never persisted). */
  readonly wallExhausted: number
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
  readonly sourceAbstentions: readonly []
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
  readonly peakSandboxes: number
  /** How the provider's health paced the pass. */
  readonly burst: BurstTelemetry
  /** What the fresh-context span-claim check reported on would-be convictions. */
  readonly spanClaims: Readonly<Record<SpanClaimFinding['kind'], number>>
  /** Convictions with a contradicted or unestablished claim that went back to their reviewer (at most one per review). */
  readonly spanClaimsSentBack: number
  /** Well-cited `INSUFFICIENT_EVIDENCE` verdicts asked which fact is missing (at most one per conversation). */
  readonly insufficientClarified: number
  /** Reviews that opened their one fresh conversation because the first still ended there. */
  readonly insufficientRetried: number
  /** Acquittals reviewed a second time because their siblings' first reviews cited lines theirs did not. */
  readonly siblingReopened: number
  /** Sealed cases per effect kind; `db_row`: those a DB sensor attested. */
  readonly effects: {
    readonly state_delta: number
    readonly disclosure: number
    /** The disclosures that rest on `admin_equals_member_identical_body` alone. */
    readonly admin_equals_member_identical_body: number
    readonly db_row: number
    /** The disclosures whose counterparty mint only the raw bytes show (`opaque-mint-carrier.ts`). */
    readonly opaque_bytes: number
  }
}

const labelsOf = (draw: HostDraw): LabelPermutation => {
  const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
  return [a!, b!, c!]
}

/** Every witness of a lead, read back; malformed evidence names no witness set that can be trusted. */
export function witnessesOf(
  { snapshotOf }: Pick<Tier2JudgedPass, 'snapshotOf'>,
  lead: StoredVerificationLead,
): LeadWitnesses {
  const read = (ref: StoredWitnessRef): LeadWitness | null => {
    const snapshot = snapshotOf(lead, ref)
    return snapshot === null ? null : { ref, snapshot }
  }
  const ownRef = ownWitnessRefOf(lead)
  const own = ownRef === null ? null : read(ownRef)
  const refs = alternateWitnessRefsOf(lead)
  if (own === null || refs === null) return { kind: 'unreadable' }
  const alternates = refs.map(ref => ({ ref, witness: read(ref) }))
  const witnesses = [own, ...alternates.flatMap(({ witness }) => witness ?? [])] as const
  const [lost, ...others] = alternates.flatMap(({ ref, witness }) =>
    witness === null ? [ref] : [],
  )
  return lost === undefined
    ? { kind: 'complete', witnesses }
    : { kind: 'partial', witnesses, unreadable: [lost, ...others] }
}

/** The brief of one sealed case: a function of the case and the draw alone, so nothing withheld can reach it. */
export function briefOfCase(
  { doc, premise }: SealedEffectCase,
  call: {
    readonly leadId: string
    readonly labels: LabelPermutation
  },
): AttorneyBrief {
  const offer: VerdictOffer = { labels: call.labels, ...premise }
  return {
    leadId: call.leadId,
    system: defenseAttorneySystemPromptOf(offer.scope),
    caseFile: projectDefenseCaseFile(doc),
    priorBodies: priorExchangeBodiesOf(doc),
    verdictTool: submitVerdictTool(offer),
    ...offer,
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
  readonly question: ReviewQuestion
  /** The keys of the sibling facts its case file shows (its acquittal key covers them). */
  readonly shownDenials: readonly string[]
  /** How many observed denials and identity reads the case file shows. */
  readonly shown: {
    readonly denials: number
    readonly identityReads: number
    readonly ownerReads: number
  }
  readonly effect: SealedEffectCase['effect']
  readonly bearing: SealedEffectCase['bearing']
}

interface PreparedPass {
  readonly intake: readonly ReviewIntake[]
  /** Settled at `$0`, no conversation. */
  readonly decided: readonly LeadJudgedOutcome[]
  /** In intake order. */
  readonly briefed: readonly BriefedCase[]
  /** The label order of each case's second review, should it earn one (index-aligned with `briefed`). */
  readonly reopenLabels: readonly LabelPermutation[]
  readonly witnessesSettled: number
}

/** The `$0` abstain of a vetoed lead (no brief exists, so the packet hash covers the refusal itself). */
function refusedOutcome(
  lead: StoredVerificationLead,
  refusal: Extract<ThinWireSettlement, { readonly kind: 'refused' }>,
): LeadJudgedOutcome {
  const { reason, detail } = thinWireGapOf(refusal)
  const assessment: AbstainAssessment = {
    tier: 'abstain',
    ciExitPolicy: 0,
    operation: operationOf(lead),
    reason,
    detail,
    packetSha256: sha256Of([lead.id, reason, detail]),
  }
  return {
    kind: 'abstain',
    abstention: { lead, assessment, reply: null, observedDenialCount: null, acquittalKey: null },
  }
}

const operationOf = (lead: StoredVerificationLead): string =>
  `${lead.method.toUpperCase()} ${lead.pathTemplate}`

/** A case over recorded exchanges whose capsule holds no probe exchange: nothing a reviewer or its check could read. */
const PROBE_UNRESOLVED: LeadJudgedOutcome = { kind: 'suspected', reason: 'snapshot_unresolved' }

/** Build every brief BEFORE any call (one draw sequence: a seeded replay is exact). */
function prepare(pass: Tier2JudgedPass, draw: HostDraw): PreparedPass {
  const { secrets, settledChoices } = pass
  let witnessesSettled = pass.leads.reduce(
    (n, lead) => n + (settledChoices.get(lead)?.witnessesRead ?? 0),
    0,
  )
  const candidates = selectUnifiedReviewCandidates(
    {
      leads: pass.leads,
      witnessesOf: lead => {
        const witnesses = witnessesOf(pass, lead)
        witnessesSettled += witnesses.kind === 'unreadable' ? 0 : witnesses.witnesses.length
        return witnesses
      },
      observedDenialsOf: pass.observedDenialsOf,
      effects: pass.effects,
      authority: pass.authority,
      secrets,
      source: pass.source,
      settledChoices,
    },
    draw,
  )
  const intake = withoutAcquitted(candidates, pass.repo.intakeHeadSha, pass.source)
  const decided: LeadJudgedOutcome[] = []
  const briefed: BriefedCase[] = []
  for (const entry of intake) {
    switch (entry.kind) {
      case 'snapshot_unresolved':
        decided.push({ kind: 'suspected', reason: 'snapshot_unresolved' })
        break
      case 'refused':
        decided.push(refusedOutcome(entry.lead, entry.refusal))
        break
      case 'excluded':
        decided.push({
          ...{ kind: 'source_excluded', reason: entry.reason, detail: exclusionDetailOf(entry) },
        })
        break
      case 'review': {
        const { lead, case: sealedCase, question, shownDenials } = entry
        const probe = spanClaimProbeOf(sealedCase.doc)
        if (probe === null) {
          decided.push(PROBE_UNRESOLVED)
          break
        }
        const brief = briefOfCase(sealedCase, { leadId: lead.id, labels: labelsOf(draw) })
        briefed.push({
          ...packetOf(brief),
          entry,
          lead,
          question,
          shownDenials,
          shown: {
            denials: sealedCase.doc.observedDenials.length,
            identityReads: sealedCase.doc.actorIdentity.length,
            ownerReads: sealedCase.doc.ownerIdentity.length,
          },
          brief,
          review: { kind: 'sealed_effect', probe },
          effect: sealedCase.effect,
          bearing: sealedCase.bearing,
        })
        break
      }
      default:
        return assertNever(entry, 'ReviewIntake')
    }
  }
  // Drawn after every first brief, so a second review never moves the draw of a first one.
  const reopenLabels = briefed.map(() => labelsOf(draw))
  return { intake, decided, briefed, reopenLabels, witnessesSettled }
}

/** A review that ended without an assessment: what its case settles as. */
interface UnassessedReview {
  readonly kind: 'unassessed'
  readonly outcome: LeadJudgedOutcome
}

/** What the host makes of one finished conversation. Nothing is recorded here. */
function assessedReviewOf(
  pass: Tier2JudgedPass,
  { lead, brief, packetSha256, effect, bearing }: BriefedCase,
  outcome: Adjudication,
  { checked }: ReviewTally,
): AssessedReview | UnassessedReview {
  const unassessed = (end: LeadJudgedOutcome): UnassessedReview => ({
    kind: 'unassessed',
    outcome: end,
  })
  // The lead was already reported unsettled at the abort: a late verdict is never persisted behind the summary.
  if (pass.signal.aborted || outcome.kind === 'wall_exhausted') return unassessed(WALL_EXHAUSTED)
  if (outcome.kind === 'host_fault') {
    checked(outcome)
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
  })
  return outcome.kind === 'replied'
    ? {
        kind: 'assessed',
        verdict,
        reply: outcome.reply,
        inspected: inspectedSpansOf(outcome.checks),
      }
    : { kind: 'assessed', verdict, reply: null, inspected: [] }
}

/** Record what a case settled on: the one caller of `record`, and of `onAbstain` for an argued case. */
function settle(
  pass: Tier2JudgedPass,
  { lead, question, shownDenials, shown }: BriefedCase,
  settled: SettledTier2Outcome,
): LeadJudgedOutcome {
  if (pass.signal.aborted) return WALL_EXHAUSTED
  const { verdict, reply } = settled.review
  switch (verdict.tier) {
    case 'abstain': {
      const ref = { lead, question, shownDenials }
      const outcome: AbstainedOutcome = {
        kind: 'abstain',
        abstention: {
          lead,
          assessment: verdict,
          reply,
          observedDenialCount: shown.denials,
          acquittalKey: sealAcquittal(pass.repo.intakeHeadSha, ref, settled),
        },
      }
      pass.onAbstain(outcome)
      return outcome
    }
    case 'judged':
      pass.record(lead, verdict)
      return { kind: 'judged' }
    default:
      return assertNever(verdict, 'Tier2Assessment')
  }
}

/** A first review as its siblings see it: the lines it cited, and its case settled or still held. */
type WaveOneEnd = { readonly inspected: readonly CommittedSpanCoord[] } & (
  | { readonly kind: 'settled'; readonly outcome: LeadJudgedOutcome }
  | { readonly kind: 'held'; readonly first: WaveOneReviewOutcome }
)

/** The run's wall ended the review first. */
const CUT: WaveOneEnd = { kind: 'settled', outcome: WALL_EXHAUSTED, inspected: [] }

/** The first review of one case. Only an acquittal with siblings is held; every other end settles at once. */
async function waveOneOf(
  pass: Tier2JudgedPass,
  sealed: BriefedCase,
  hasSiblings: boolean,
  tally: ReviewTally,
): Promise<WaveOneEnd> {
  const review = assessedReviewOf(pass, sealed, await adjudicate(pass, sealed, tally), tally)
  if (review.kind === 'unassessed')
    return { kind: 'settled', outcome: review.outcome, inspected: [] }
  const { inspected } = review
  const first: WaveOneReviewOutcome = { kind: 'wave_one', review }
  if (hasSiblings && isAcquittal(first)) return { kind: 'held', first, inspected }
  const alone = settleWaveOne(first, [])
  // Alone, a review read all there is to pool.
  if (alone.kind === 'reopen') throw new Error('A review without siblings was reopened.')
  return { kind: 'settled', outcome: settle(pass, sealed, alone), inspected }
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

/** The second review of a held acquittal, and what the case settles on. A host fault never erases the first answer. */
async function waveTwoOf(
  pass: Tier2JudgedPass,
  reopened: BriefedCase,
  first: WaveOneReviewOutcome,
  tally: ReviewTally,
): Promise<LeadJudgedOutcome> {
  const end = await adjudicateReopened(pass, reopened, tally)
  const second = assessedReviewOf(pass, reopened, end, tally)
  return settle(pass, reopened, settleWaveTwo(first, second.kind === 'assessed' ? second : null))
}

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

/** Argue every case, paced within `lanes`, each settling on its own. */
export async function runTier2JudgedPass(pass: Tier2JudgedPass): Promise<Tier2JudgedSummary> {
  const { timeline } = pass
  const { intake, decided, briefed, reopenLabels, witnessesSettled } = timeline.planning(
    () => prepare(pass, hostDrawOf(pass.random)),
    prepared => reviewPlanOf(pass, prepared.intake, prepared.briefed),
  )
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
  /** One conversation in a lane of its own, given back before anything waits on another case. */
  const inSandbox = async (
    c: BriefedCase,
    position: number,
    run: () => Promise<WaveOneEnd>,
  ): Promise<WaveOneEnd> => {
    if (!(await pacer.admit(position))) return CUT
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
    }
    return end
  }
  const waveOne = (c: BriefedCase, position: number): Promise<WaveOneEnd> =>
    inSandbox(c, position, () => {
      timeline.opened(c)
      argued += 1
      return waveOneOf(pass, c, (siblings.get(c) ?? []).length > 0, tally)
    })
  /** Settle a held acquittal once every first review of its resource ended; a second review queues behind all first ones. */
  const resolveHeld = async (
    c: BriefedCase,
    position: number,
    first: WaveOneReviewOutcome,
    firstEnds: ReadonlyMap<BriefedCase, Promise<WaveOneEnd>>,
  ): Promise<LeadJudgedOutcome> => {
    const ends = await Promise.all((siblings.get(c) ?? []).flatMap(s => firstEnds.get(s) ?? []))
    const settled = settleWaveOne(
      first,
      ends.map(({ inspected }) => inspected),
    )
    if (settled.kind === 'settled') {
      try {
        return settle(pass, c, settled)
      } catch (error) {
        timeline.threw(c, error)
        return settlementFaulted(c.leadId, error)
      }
    }
    const reopened = reopenedCaseOf(c, reopenLabels[position]!, settled.pool)
    const end = await inSandbox(reopened, briefed.length + position, async () => {
      siblingReopened += 1
      timeline.reopened(c, { ...packetOf(reopened.brief), caseFile: reopened.brief.caseFile })
      const outcome = await waveTwoOf(pass, reopened, first, tally)
      return { kind: 'settled', outcome, inspected: [] }
    })
    // A second review settles its case: only a first one is ever held.
    return end.kind === 'settled' ? end.outcome : WALL_EXHAUSTED
  }
  let settled: LeadJudgedOutcome[]
  try {
    // The pacer opens `briefed` in intake order; an abort opens no further case. A case never rejects.
    const firstEnds = new Map(briefed.map((c, position) => [c, waveOne(c, position)]))
    const settleCase = async (c: BriefedCase, position: number): Promise<LeadJudgedOutcome> => {
      const end = await firstEnds.get(c)!
      const outcome =
        end.kind === 'held' ? await resolveHeld(c, position, end.first, firstEnds) : end.outcome
      timeline.settled(c, reviewEndOf(outcome, pass.signal))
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
  return {
    leads: settled.length,
    judged: countOf('judged'),
    sourceEvidenced: 0,
    wallExhausted: countOf('unsettled'),
    faulted: countOf('faulted'),
    hostFaults: checked.flatMap(f => (f.kind === 'host_fault' ? [f] : [])),
    faultedLeads: settled.flatMap(o => (o.kind === 'faulted' ? [o.fault] : [])),
    outcomes: Object.fromEntries(outcomes),
    abstentions: settled.flatMap(o => (o.kind === 'abstain' ? [o.abstention] : [])),
    sourceAbstentions: [],
    sourceOnly: unwitnessedLeadsOf(pass, intake),
    argued,
    witnessesSettled,
    observedDenialCount: briefed.reduce((n, c) => n + c.shown.denials, 0),
    actorIdentityCount: briefed.reduce((n, c) => n + c.shown.identityReads, 0),
    ownerIdentityCount: briefed.reduce((n, c) => n + c.shown.ownerReads, 0),
    peakSandboxes: burst.peakInFlight,
    burst,
    spanClaims: {
      consistent: claimsOf('consistent'),
      contradicted: claimsOf('contradicted'),
      self_inconsistent: claimsOf('self_inconsistent'),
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
      admin_equals_member_identical_body: effectCount(
        e => e.kind === 'disclosure' && e.bearing.kind === 'two_role_identical_body',
      ),
      db_row: effectCount(e => e.kind === 'state_delta' && e.plane === 'db_row'),
      opaque_bytes: effectCount(e => e.kind === 'disclosure' && e.carrier.kind === 'opaque_bytes'),
    },
  }
}
