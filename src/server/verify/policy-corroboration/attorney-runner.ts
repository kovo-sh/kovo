/**
 * The ONE post-loop review pass over a run's open `verification_leads` and board leads, pure over its ports (the live run
 * close and the offline replays drive the SAME function; only the `AttorneyPort` differs).
 *
 * Per case, the host:
 *   1. decides at `$0` what review it earns (`unified-intake.ts`): a sealed LIVE effect and a source-only case are both
 *      argued here, a vetoed or already settled one is not, nor one an earlier close of the run acquitted on the same
 *      evidence (`acquittal-cache.ts`);
 *   2. projects the blinded case file (a sealed effect from the ONE witness picked by host wire facts: an endpoint whose
 *      witness settled `abstain.label_intentionally_open` is never re-argued on another draw, no multi-draw conviction
 *      fishing) and draws the per-call `submit_verdict` label permutation (`host-draw.ts`);
 *   3. hands the brief to ONE attorney conversation. At most `lanes` conversations (one sandbox each) are open at once:
 *      the dedicated-mount path of the sandbox pool has no bound of its own. No per-case step, turn or call cap exists;
 *      the pass ends at the caller's `signal` (its registered wall). Each case settles on its own: one still arguing
 *      or still waiting when the wall aborts is `unsettled.wall_exhausted`, one whose conversation, claim check or
 *      settlement throws is `faulted.lead_fault` (`host-review-fault.ts`: a host error is never a model abstain), and
 *      neither erases a sibling's already persisted verdict;
 *   4. decodes the `submit_verdict` arguments fail closed, resolves every citation at the pinned intake commit
 *      (`git show <intakeHeadSha>:<path>`, universal lexical liveness);
 *   5. before a conviction settles, runs the port's fresh-context span-claim check (`span-claim-check.ts`) over ONLY the
 *      attorney's factual assertions, the masked lines of its cited spans and the probe JSON:
 *      a contradiction abstains `span_claim_mismatch`, no usable report `span_claim_check_failed`. Both mints
 *      require its finding, so no conviction of either tier settles unchecked.
 * A sealed effect settles only through `verdict.ts` (`judged`, Tier 2) and a source-only case only through
 * `tier3-verdict-mint.ts` (`source_evidenced`, Tier 3); the two record sinks take different brands. Sealed effects are
 * queued first, then the source-only cases that wait for none of them (`attorney-lane-order.ts`). A
 * source-only case waits for the sealed ones on its own operation AND question (contract and actors), then for the source-only cases queued before it on the identical one: once one of them settled a verdict or was
 * acquitted (`label_intentionally_open`), that question is not argued again there, while a case of another contract (an injection beside an access-control review) or other actors (a
 * same-tenant role claim beside a cross-tenant review) keeps its own review. Every abstain is returned with its full detail (advisory telemetry);
 * nothing here writes `findings`, reaches the kernel, or changes a confirmed count or CI exit code.
 */
import { createHash } from 'node:crypto'
import type { NamedSecret } from '../../redact.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { alternateWitnessRefsOf, ownWitnessRefOf, type StoredWitnessRef } from '../../../lead.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { runBoundedParallel } from '../../core/budgets/run-safety-budgets-parallel.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import {
  defenseAttorneySystemPromptOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from './case-file.ts'
import { hostReviewFaultOf, type HostReviewFault } from './host-review-fault.ts'
import { hostDrawOf, shuffled, type HostDraw, type HostRandomSource } from './host-draw.ts'
import type { CitedSpan, PinnedRepo, SourceLiveness } from './span-attestor.ts'
import { maskedSpanText, verifyCitedSpans } from './span-attestor.ts'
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
import {
  DEFENSE_ATTORNEY_LABELS,
  convictionBeforeSpanClaimOf,
  type AdjudicatedOutcome,
  type AttorneyOutcome,
  type DefenseAttorneyReply,
  type LabelPermutation,
} from './reviewer-reply.ts'
import type { WithholdsPriorJudgment } from './blindness.ts'
import { sealedAcquittalKeyOf, sourceAcquittalKeyOf, withoutAcquitted } from './acquittal-cache.ts'
import {
  settleTier2Assessment,
  thinWireGapOf,
  type AbstainAssessment,
  type JudgedAssessment,
} from './verdict.ts'
import { projectSourceCase } from './source-only-case.ts'
import type { RunAuthority } from './state-pollution.ts'
import type { SealedEffectSource, ThinWireSettlement } from './thin-wire-effect.ts'
import { asksSameQuestion, type FactScope, type ReviewQuestion } from './verdict-facts-shared.ts'
import {
  settleSourceEvidencedVerdict,
  type SettledSourceEvidence,
  type SourceEvidenceIntakeRef,
  type SourceEvidenceSettlement,
} from './tier3-verdict-mint.ts'
import { attorneyLaneOrder, waitsForSealed } from './attorney-lane-order.ts'
import {
  isExactlyOperation,
  selectUnifiedReviewCandidates,
  type LeadWitness,
  type LeadWitnesses,
  type SealedEffectCase,
  type SourceOnlyCase,
  type SourceReviewExclusion,
  type SourceReviewFactsOfRun,
  type SourceReviewSubject,
} from './unified-intake.ts'

/**
 * The attorney's ENTIRE input: the shared system prompt, the case file, and this call's verdict tool. The
 * `VerdictOffer` half (label order, fact scope, decoded operation) is what the decoder checks the call against. No field
 * can carry what an earlier judge or worker said about the lead (`WithholdsPriorJudgment`).
 */
export interface AttorneyBrief extends VerdictOffer, WithholdsPriorJudgment {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  readonly verdictTool: SubmitVerdictToolSchema
}

/** One attorney conversation's end: the raw `submit_verdict` arguments, why the model gave none, or the host's error. */
export type AttorneyInvocation =
  | { readonly kind: 'submitted'; readonly args: unknown }
  | { readonly kind: 'no_verdict'; readonly detail: string }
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
 * The injected attorney: every `argue` call is one fresh, isolated conversation; `spanClaims` is the fresh-context
 * check every would-be conviction passes (an offline replay injects its own explicit one).
 */
export interface AttorneyPort {
  readonly argue: (brief: AttorneyBrief, signal: AbortSignal) => Promise<AttorneyInvocation>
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
  /** What the run left for a source-only review besides its leads, and where such a verdict is persisted. */
  readonly source: SourceReviewFactsOfRun & {
    readonly record: (subject: SourceReviewSubject, verdict: SettledSourceEvidence) => void
  }
  /** The run's DB / OS sensor facts (`wire_only`: none bound). */
  readonly effects: SealedEffectSource
  /** The run's own authority changes, which every witness is settled under (`NO_RUN_AUTHORITY`: no run is recorded). */
  readonly authority: RunAuthority
  readonly record: (lead: StoredVerificationLead, verdict: JudgedAssessment) => void
  /** Told of every abstain as its case settles, so an acquittal outlives a crash later in the pass. */
  readonly onAbstain: (abstained: AbstainedOutcome) => void
  readonly attorney: AttorneyPort
  readonly liveness: SourceLiveness
  readonly random: HostRandomSource
  readonly secrets: readonly NamedSecret[]
  /** Attorney sandboxes open at once (the run's worker lanes); further leads wait, none is dropped. */
  readonly lanes: number
  /** Aborts at the run's registered `maxDurationMs` wall (or the run's own abort). */
  readonly signal: AbortSignal
}

/** One lead's settled abstain: the host assessment plus the attorney's decoded reply (`null`: failed / malformed). */
export interface LeadAbstention {
  readonly lead: StoredVerificationLead
  readonly assessment: AbstainAssessment
  readonly reply: DefenseAttorneyReply | null
  /** The cache key of a `label_intentionally_open` acquittal; `null` for any other abstain. */
  readonly acquittalKey: string | null
}

/** One source-only case's settled abstain (`reply: null`: the conversation failed or its last call was malformed). */
export interface SourceAbstention {
  readonly subject: SourceReviewSubject
  readonly settlement: Extract<SourceEvidenceSettlement, { kind: 'abstain' }>
  readonly reply: DefenseAttorneyReply | null
  /** As on {@link LeadAbstention}. */
  readonly acquittalKey: string | null
}

export type LeadJudgedOutcome =
  | { readonly kind: 'judged' }
  | { readonly kind: 'abstain'; readonly abstention: LeadAbstention }
  | { readonly kind: 'source_evidenced' }
  | { readonly kind: 'source_abstain'; readonly abstention: SourceAbstention }
  | { readonly kind: 'source_excluded'; readonly reason: SourceReviewExclusion }
  | { readonly kind: 'suspected'; readonly reason: 'snapshot_unresolved' }
  | { readonly kind: 'unsettled'; readonly reason: 'wall_exhausted' }
  | { readonly kind: 'faulted'; readonly reason: 'lead_fault' }

/** A case that settled `abstain`, a sealed effect's or a source-only one's. */
export type AbstainedOutcome = Extract<LeadJudgedOutcome, { kind: 'abstain' | 'source_abstain' }>

export interface Tier2JudgedSummary {
  /** Every case the intake decided (stored leads and board leads). */
  readonly leads: number
  readonly judged: number
  readonly sourceEvidenced: number
  /** Leads still arguing when the pass signal aborted (their late verdicts are never persisted). */
  readonly wallExhausted: number
  /** Leads whose review or settlement threw (e.g. a store fault); siblings settle and persist independently. */
  readonly faulted: number
  /** The host errors behind the `faulted` reviews (one whose settlement threw has none). */
  readonly hostFaults: readonly HostReviewFault[]
  readonly outcomes: Readonly<Record<string, number>>
  /** Every sealed effect that settled `abstain` before the wall, with its full detail (advisory telemetry). */
  readonly abstentions: readonly LeadAbstention[]
  readonly sourceAbstentions: readonly SourceAbstention[]
  /** The intake rows (`sourceLeadRef`) of every source-only case. */
  readonly sourceOnly: readonly string[]
  /** Conversations opened, and the most open at once (never above `lanes`). */
  readonly argued: number
  /** Lead witnesses read back and settled on their recorded wire. */
  readonly witnessesSettled: number
  readonly peakSandboxes: number
  /** What the fresh-context span-claim check reported on would-be convictions. */
  readonly spanClaims: Readonly<Record<SpanClaimFinding['kind'], number>>
  /** Sealed cases per effect kind; `db_row`: those a DB sensor attested. */
  readonly effects: {
    readonly state_delta: number
    readonly disclosure: number
    /** The disclosures that rest on `admin_equals_member_identical_body` alone. */
    readonly admin_equals_member_identical_body: number
    readonly db_row: number
  }
}

const labelsOf = (draw: HostDraw): LabelPermutation => {
  const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
  return [a!, b!, c!]
}

/** Every witness of a lead, read back; malformed evidence names no witness set that can be trusted. */
function witnessesOf({ snapshotOf }: Tier2JudgedPass, lead: StoredVerificationLead): LeadWitnesses {
  const read = (ref: StoredWitnessRef): LeadWitness | null => {
    const snapshot = snapshotOf(lead, ref)
    return snapshot === null ? null : { ref, snapshot }
  }
  const own = read(ownWitnessRefOf(lead))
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
    verdictTool: submitVerdictTool(offer),
    ...offer,
  }
}

/** One case with its brief built, ready for its conversation. */
type BriefedCase = {
  readonly brief: AttorneyBrief
  /** What the span-claim check compares a conviction with (never part of the brief itself). */
  readonly review: SpanClaimReview
} & (
  | {
      readonly kind: 'sealed_effect'
      readonly lead: StoredVerificationLead
      readonly question: ReviewQuestion
      readonly shownDenials: readonly string[]
      readonly effect: SealedEffectCase['effect']
      readonly bearing: SealedEffectCase['bearing']
    }
  | { readonly kind: 'source_only'; readonly case: SourceOnlyCase }
)
type SealedBrief = Extract<BriefedCase, { kind: 'sealed_effect' }>
type SourceBrief = Extract<BriefedCase, { kind: 'source_only' }>

interface PreparedPass {
  /** Settled at `$0`, no conversation. */
  readonly decided: readonly LeadJudgedOutcome[]
  /** In `attorneyLaneOrder`: a source-only case may wait for a sealed effect, never the reverse. */
  readonly briefed: readonly BriefedCase[]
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
  return { kind: 'abstain', abstention: { lead, assessment, reply: null, acquittalKey: null } }
}

const operationOf = (lead: StoredVerificationLead): string =>
  `${lead.method.toUpperCase()} ${lead.pathTemplate}`
const sha256Of = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

/** A case over recorded exchanges whose capsule holds no probe exchange: nothing a reviewer or its check could read. */
const PROBE_UNRESOLVED: LeadJudgedOutcome = { kind: 'suspected', reason: 'snapshot_unresolved' }

/** Build every brief BEFORE any call (one draw sequence, sealed effects first: a seeded replay is exact). */
function prepare(pass: Tier2JudgedPass, draw: HostDraw): PreparedPass {
  const { secrets } = pass
  let witnessesSettled = 0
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
    },
    draw,
  )
  const intake = withoutAcquitted(candidates, pass.repo.intakeHeadSha, pass.source.acquitted)
  const decided: LeadJudgedOutcome[] = []
  const sealed: SealedBrief[] = []
  const sourceCases: SourceOnlyCase[] = []
  for (const entry of intake) {
    switch (entry.kind) {
      case 'snapshot_unresolved':
        decided.push({ kind: 'suspected', reason: 'snapshot_unresolved' })
        break
      case 'refused':
        decided.push(refusedOutcome(entry.lead, entry.refusal))
        break
      case 'excluded':
        decided.push({ kind: 'source_excluded', reason: entry.reason })
        break
      case 'source_review':
        sourceCases.push(entry.case)
        break
      case 'review': {
        const { lead, case: sealedCase, question, shownDenials } = entry
        const probe = spanClaimProbeOf(sealedCase.doc)
        if (probe === null) {
          decided.push(PROBE_UNRESOLVED)
          break
        }
        sealed.push({
          kind: 'sealed_effect',
          lead,
          question,
          shownDenials,
          brief: briefOfCase(sealedCase, { leadId: lead.id, labels: labelsOf(draw) }),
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
  const sources = sourceCases.flatMap((sourceCase): SourceBrief[] => {
    const offer: VerdictOffer = { labels: labelsOf(draw), ...sourceCase.premise }
    const { system, caseFile, review } = projectSourceCase(sourceCase, { secrets, draw })
    if (review === null) {
      decided.push(PROBE_UNRESOLVED)
      return []
    }
    const leadId = sourceCase.subject.sourceLeadRef
    const verdictTool = submitVerdictTool(offer)
    const brief: AttorneyBrief = { leadId, system, caseFile, verdictTool, ...offer }
    return [{ kind: 'source_only', case: sourceCase, brief, review }]
  })
  return { decided, briefed: attorneyLaneOrder(sealed, sources), witnessesSettled }
}

/** One attorney conversation, decoded fail closed, with every citation resolved at the pinned intake commit. */
async function converse(
  pass: Tier2JudgedPass,
  brief: AttorneyBrief,
): Promise<AttorneyOutcome | HostReviewFault> {
  let invocation: AttorneyInvocation
  try {
    invocation = await pass.attorney.argue(brief, pass.signal)
  } catch (err) {
    return hostReviewFaultOf('attorney', err)
  }
  if (invocation.kind === 'host_fault') return invocation
  if (invocation.kind === 'no_verdict') return { kind: 'failed', detail: invocation.detail }
  const parse = decodeSubmitVerdict(invocation.args, brief)
  switch (parse.kind) {
    case 'malformed':
      return { kind: 'malformed', parse }
    case 'fact_rejected':
      // The last call left out or contradicted one of its own structured facts: no verdict was submitted.
      return { kind: 'failed', detail: `${parse.reason}: ${parse.detail}` }
    case 'parsed': {
      const checks = verifyCitedSpans(pass.liveness, pass.repo, parse.reply.citations)
      return { kind: 'replied', reply: parse.reply, checks }
    }
    default:
      return assertNever(parse, 'SubmitVerdictDecode')
  }
}

/** The fresh-context check of one would-be conviction's claims against its verified spans. */
async function checkSpanClaims(
  pass: Tier2JudgedPass,
  review: SpanClaimReview,
  scope: FactScope,
  reply: DefenseAttorneyReply,
  verified: readonly CitedSpan[],
): Promise<SpanClaimOutcome> {
  try {
    return await pass.attorney.spanClaims.verify(
      {
        review,
        scope,
        violationCase: reply.violationCase,
        steelmanDefense: reply.steelmanDefense,
        platformGlobalAuthority: reply.platformGlobalAuthority,
        executedBranchData: reply.executedBranchData,
        executedBranchPolicy: reply.executedBranchPolicy,
        restrictionBasis: reply.restrictionBasis,
        requirementBasis: reply.requirementBasis,
        // Index-aligned: every citation of the reply verified, in order.
        citedSpans: verified.map((span, i) => ({
          path: span.path,
          startLine: span.startLine,
          endLine: span.endLine,
          role: reply.citations[i]!.role,
          text: maskedSpanText(pass.liveness, pass.repo, span),
        })),
      },
      pass.signal,
    )
  } catch (err) {
    return hostReviewFaultOf('span_claim', err)
  }
}

type CountSpanClaim = (outcome: SpanClaimOutcome) => void

/** Settle a review the host could not finish. After the abort it was already reported unsettled. */
function faulted(pass: Tier2JudgedPass, fault: HostReviewFault, count: CountSpanClaim) {
  if (pass.signal.aborted) return WALL_EXHAUSTED
  count(fault)
  return LEAD_FAULT
}

function abstain(pass: Tier2JudgedPass, outcome: AbstainedOutcome): AbstainedOutcome {
  pass.onAbstain(outcome)
  return outcome
}

/** One conversation plus the check its mint requires; the check is asked only about a conviction nothing else refuses. */
async function adjudicate(
  pass: Tier2JudgedPass,
  { brief, review }: Pick<BriefedCase, 'brief' | 'review'>,
  count: CountSpanClaim,
): Promise<AdjudicatedOutcome | HostReviewFault> {
  const outcome = await converse(pass, brief)
  if (outcome.kind !== 'replied') return outcome
  const { reply, checks } = outcome
  const intakeCommitSha = pass.repo.intakeHeadSha
  const argued = convictionBeforeSpanClaimOf({ reply, checks, premise: brief, intakeCommitSha })
  // The mint reports this same gap first; nothing is left to check.
  if (argued.kind === 'gap')
    return { ...outcome, spanClaim: { kind: 'unverifiable', detail: argued.reason } }
  const spanClaim = await checkSpanClaims(pass, review, brief.scope, reply, argued.spans)
  if (spanClaim.kind === 'host_fault') return spanClaim
  count(spanClaim)
  return { ...outcome, spanClaim }
}

/** Settle one sealed effect, through the Tier 2 mint alone. */
async function judge(
  pass: Tier2JudgedPass,
  { lead, question, shownDenials, brief, review, effect, bearing }: SealedBrief,
  count: CountSpanClaim,
): Promise<LeadJudgedOutcome> {
  const outcome = await adjudicate(pass, { brief, review }, count)
  if (outcome.kind === 'host_fault') return faulted(pass, outcome, count)
  const verdict = settleTier2Assessment({
    operation: operationOf(lead),
    packetSha256: sha256Of(brief),
    outcome,
    premise: brief,
    intakeCommitSha: pass.repo.intakeHeadSha,
    thinWire: { kind: 'live_effect', effect, bearing },
  })
  // The lead was already reported unsettled at the abort: a late verdict is never persisted behind the summary.
  if (pass.signal.aborted) return WALL_EXHAUSTED
  switch (verdict.tier) {
    case 'abstain': {
      const reply = outcome.kind === 'replied' ? outcome.reply : null
      const acquittalKey =
        verdict.reason === 'label_intentionally_open'
          ? sealedAcquittalKeyOf(pass.repo.intakeHeadSha, { lead, question, shownDenials })
          : null
      return abstain(pass, {
        kind: 'abstain',
        abstention: { lead, assessment: verdict, reply, acquittalKey },
      })
    }
    case 'judged':
      pass.record(lead, verdict)
      return { kind: 'judged' }
    default:
      return assertNever(verdict, 'Tier2Assessment')
  }
}

/** Where the verdict of a source-only case says that its review started. */
export const intakeRefOf = ({ origin }: SourceOnlyCase): SourceEvidenceIntakeRef => {
  switch (origin.kind) {
    case 'board_lead':
      return { intakeSource: 'board_lead', wireWitness: null }
    case 'kernel_reject':
      return { intakeSource: 'kernel_reject_unreviewed', wireWitness: origin.witness }
    case 'explore_wire': {
      const { probeExchangeId, exchangeIds } = origin
      return { intakeSource: 'explore_wire', wireWitness: null, probeExchangeId, exchangeIds }
    }
    default:
      return assertNever(origin, 'SourceOnlyOrigin')
  }
}

/** Settle one source-only case, through the Tier 3 mint alone. */
async function reviewSource(
  pass: Tier2JudgedPass,
  { case: sourceCase, brief, review }: SourceBrief,
  count: CountSpanClaim,
): Promise<LeadJudgedOutcome> {
  const { subject, vulnClass, premise, unproved } = sourceCase
  const outcome = await adjudicate(pass, { brief, review }, count)
  if (outcome.kind === 'host_fault') return faulted(pass, outcome, count)
  const settlement = settleSourceEvidencedVerdict({
    intake: intakeRefOf(sourceCase),
    vulnClass,
    premise,
    unproved,
    intakeCommitSha: pass.repo.intakeHeadSha,
    packetSha256: sha256Of(brief),
    outcome,
  })
  // Already reported unfinished at the abort: a late verdict is never persisted behind the summary.
  if (pass.signal.aborted) return WALL_EXHAUSTED
  switch (settlement.kind) {
    case 'source_evidenced':
      pass.source.record(subject, settlement.verdict)
      return { kind: 'source_evidenced' }
    case 'abstain': {
      const reply = outcome.kind === 'replied' ? outcome.reply : null
      const acquittalKey =
        settlement.reason === 'label_intentionally_open'
          ? sourceAcquittalKeyOf(pass.repo.intakeHeadSha, sourceCase)
          : null
      return abstain(pass, {
        kind: 'source_abstain',
        abstention: { subject, settlement, reply, acquittalKey },
      })
    }
    default:
      return assertNever(settlement, 'SourceEvidenceSettlement')
  }
}

type SourceOutcome = Promise<LeadJudgedOutcome>
const WALL_EXHAUSTED: LeadJudgedOutcome = { kind: 'unsettled', reason: 'wall_exhausted' }
const LEAD_FAULT: LeadJudgedOutcome = { kind: 'faulted', reason: 'lead_fault' }

const outcomeKey = (o: LeadJudgedOutcome): string => {
  switch (o.kind) {
    case 'judged':
    case 'source_evidenced':
      return o.kind
    case 'abstain':
      return `abstain.${o.abstention.assessment.reason}`
    case 'source_abstain':
      return `source_abstain.${o.abstention.settlement.reason}`
    case 'source_excluded':
    case 'suspected':
    case 'unsettled':
    case 'faulted':
      return `${o.kind}.${o.reason}`
    default:
      return assertNever(o, 'LeadJudgedOutcome')
  }
}

/** What the settled sealed reviews of one operation and question (contract and actors) leave a source-only case on it (`null`: its own review). */
function sealedExclusionOf(settled: readonly LeadJudgedOutcome[]): SourceReviewExclusion | null {
  if (settled.some(o => o.kind === 'judged')) return 'already_corroborated'
  // An acquittal answered the same question over a live effect: another draw would only fish for a conviction.
  return settled.some(
    o => o.kind === 'abstain' && o.abstention.assessment.reason === 'label_intentionally_open',
  )
    ? 'covered_by_live_effect'
    : null
}

/** What the settled source-only reviews of one operation and identical question leave a later one (`null`: its own). */
const sourceExclusionOf = (settled: readonly LeadJudgedOutcome[]): SourceReviewExclusion | null =>
  settled.some(
    o =>
      o.kind === 'source_evidenced' ||
      (o.kind === 'source_abstain' &&
        o.abstention.settlement.reason === 'label_intentionally_open'),
  )
    ? 'already_source_reviewed'
    : null

/** Argue every case, at most `lanes` at once (one fresh conversation per case, each settling on its own). */
export async function runTier2JudgedPass(pass: Tier2JudgedPass): Promise<Tier2JudgedSummary> {
  const { decided, briefed, witnessesSettled } = prepare(pass, hostDrawOf(pass.random))
  for (const o of decided) if (o.kind === 'abstain') abstain(pass, o)
  let onAbort = (): void => undefined
  const aborted = new Promise<LeadJudgedOutcome>(resolve => {
    onAbort = () => resolve(WALL_EXHAUSTED)
    if (pass.signal.aborted) onAbort()
    else pass.signal.addEventListener('abort', onAbort, { once: true })
  })
  let argued = 0
  let open = 0
  let peakSandboxes = 0
  const checked: SpanClaimOutcome[] = []
  const count: CountSpanClaim = outcome => void checked.push(outcome)
  const inSandbox = async (run: () => Promise<LeadJudgedOutcome>): Promise<LeadJudgedOutcome> => {
    argued += 1
    open += 1
    peakSandboxes = Math.max(peakSandboxes, open)
    try {
      return await Promise.race([run(), aborted])
    } catch {
      return LEAD_FAULT
    } finally {
      open -= 1
    }
  }
  // Sealed conversations. They are queued first, so every one is under way before a source-only case waits on it.
  const settling: { sealed: SealedBrief; outcome: Promise<LeadJudgedOutcome> }[] = []
  // Source-only cases under way: two of one operation and question are argued one after the other, in queue order.
  const reviewing: { subject: SourceReviewSubject; vulnClass: string; outcome: SourceOutcome }[] =
    []
  const argueSource = async (c: SourceBrief, earlier: readonly SourceOutcome[]) => {
    const sameReview = await Promise.all(
      settling.flatMap(({ sealed, outcome }) => (waitsForSealed(c, sealed) ? [outcome] : [])),
    )
    const reason = sealedExclusionOf(sameReview) ?? sourceExclusionOf(await Promise.all(earlier))
    if (pass.signal.aborted) return WALL_EXHAUSTED
    if (reason !== null) return { kind: 'source_excluded', reason } as const
    return inSandbox(() => reviewSource(pass, c, count))
  }
  const argueOne = async (c: BriefedCase): Promise<LeadJudgedOutcome> => {
    switch (c.kind) {
      case 'sealed_effect': {
        const outcome = inSandbox(() => judge(pass, c, count))
        settling.push({ sealed: c, outcome })
        return outcome
      }
      case 'source_only': {
        const { subject, vulnClass } = c.case
        const earlier = reviewing.flatMap(r =>
          isExactlyOperation(r.subject, subject) && asksSameQuestion(r.vulnClass, vulnClass)
            ? [r.outcome]
            : [],
        )
        const outcome = argueSource(c, earlier)
        reviewing.push({ subject, vulnClass, outcome })
        return outcome
      }
      default:
        return assertNever(c, 'BriefedCase')
    }
  }
  let settled: LeadJudgedOutcome[]
  try {
    const results = await runBoundedParallel(briefed, pass.lanes, argueOne, {
      signal: pass.signal,
    })
    // `argueOne` never rejects, so a failed record is a case the abort kept from starting.
    settled = [...decided, ...results.map(r => (r.ok ? r.value : WALL_EXHAUSTED))]
  } finally {
    pass.signal.removeEventListener('abort', onAbort)
  }
  const outcomes = new Map<string, number>()
  for (const o of settled) outcomes.set(outcomeKey(o), (outcomes.get(outcomeKey(o)) ?? 0) + 1)
  const effectCount = (hit: (e: SealedEffectCase['effect']) => boolean): number =>
    briefed.filter(c => c.kind === 'sealed_effect' && hit(c.effect)).length
  const claimsOf = (kind: SpanClaimFinding['kind']): number =>
    checked.filter(f => f.kind === kind).length
  const countOf = (kind: LeadJudgedOutcome['kind']): number =>
    settled.filter(o => o.kind === kind).length
  return {
    leads: settled.length,
    judged: countOf('judged'),
    sourceEvidenced: countOf('source_evidenced'),
    wallExhausted: countOf('unsettled'),
    faulted: countOf('faulted'),
    hostFaults: checked.flatMap(f => (f.kind === 'host_fault' ? [f] : [])),
    outcomes: Object.fromEntries(outcomes),
    abstentions: settled.flatMap(o => (o.kind === 'abstain' ? [o.abstention] : [])),
    sourceAbstentions: settled.flatMap(o => (o.kind === 'source_abstain' ? [o.abstention] : [])),
    sourceOnly: briefed.flatMap(c =>
      c.kind === 'source_only' ? [c.case.subject.sourceLeadRef] : [],
    ),
    argued,
    witnessesSettled,
    peakSandboxes,
    spanClaims: {
      consistent: claimsOf('consistent'),
      contradicted: claimsOf('contradicted'),
      unverifiable: claimsOf('unverifiable'),
    },
    effects: {
      state_delta: effectCount(e => e.kind === 'state_delta'),
      disclosure: effectCount(e => e.kind === 'disclosure'),
      admin_equals_member_identical_body: effectCount(
        e => e.kind === 'disclosure' && e.bearing.kind === 'two_role_identical_body',
      ),
      db_row: effectCount(e => e.kind === 'state_delta' && e.plane === 'db_row'),
    },
  }
}
