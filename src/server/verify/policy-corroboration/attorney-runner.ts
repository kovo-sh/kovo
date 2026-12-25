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
 *      or still waiting when the wall aborts is `unsettled.wall_exhausted`, one whose settlement throws is
 *      `faulted.lead_fault`, and neither erases a sibling's already persisted verdict;
 *   4. decodes the `submit_verdict` arguments fail closed, resolves every citation at the pinned intake commit
 *      (`git show <intakeHeadSha>:<path>`, universal lexical liveness);
 *   5. before a conviction settles, runs the port's fresh-context span-claim check (`span-claim-check.ts`) over ONLY the
 *      attorney's factual assertions, the masked lines of its cited spans, the probe JSON and its post-run requests:
 *      a contradiction abstains `span_claim_mismatch`, no usable report `span_claim_check_failed`. An `unwired` check
 *      (offline replay) is skipped for a sealed effect; a source-only case has nothing else behind it and abstains.
 * A sealed effect settles only through `verdict.ts` (`judged`, Tier 2) and a source-only case only through
 * `tier3-verdict-mint.ts` (`source_evidenced`, Tier 3); the two record sinks take different brands. Sealed effects are
 * queued first, and a source-only case waits for the sealed ones on its own operation AND question (contract and
 * actors): once one of them settled `judged` or was acquitted (`label_intentionally_open`), that question is not argued
 * again there, while a case of another contract (an injection beside an access-control review) or other actors (a
 * same-tenant role claim beside a cross-tenant review) keeps its own review. Every abstain is returned with its full detail (advisory telemetry);
 * nothing here writes `findings`, reaches the kernel, or changes a confirmed count or CI exit code.
 */
import { createHash } from 'node:crypto'
import type { NamedSecret } from '../../redact.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { runBoundedParallel } from '../../core/budgets/run-safety-budgets-parallel.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import {
  defenseAttorneySystemPromptOf,
  type AttorneyNetwork,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from './case-file.ts'
import { hostDrawOf, shuffled, type HostDraw, type HostRandomSource } from './host-draw.ts'
import type { PostRunExchange } from './post-run-exchanges.ts'
import type { CitedSpan, PinnedRepo, SourceLiveness } from './span-attestor.ts'
import { maskedSpanText, verifyCitedSpans } from './span-attestor.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheck,
  type SpanClaimFinding,
  type SpanClaimProbe,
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
  replyGapOf,
  type AttorneyOutcome,
  type DefenseAttorneyReply,
  type LabelPermutation,
} from './reviewer-reply.ts'
import {
  sealedAcquittalKeyOf,
  sourceAcquittalKeyOf,
  withoutAcquitted,
  type AcquittalScope,
} from './acquittal-cache.ts'
import {
  settleTier2Assessment,
  thinWireGapOf,
  type AbstainAssessment,
  type JudgedAssessment,
} from './verdict.ts'
import { projectSourceCase, sourceReviewerSystemPromptOf } from './source-only-case.ts'
import type { SealedEffectSource, ThinWireSettlement } from './thin-wire-effect.ts'
import {
  answersQuestion,
  reviewedQuestionOf,
  type FactScope,
  type ReviewedQuestion,
} from './verdict-facts-shared.ts'
import {
  settleSourceEvidencedVerdict,
  type SettledSourceEvidence,
  type SourceEvidenceIntakeRef,
  type SourceEvidenceSettlement,
} from './tier3-verdict-mint.ts'
import {
  coversOperation,
  selectUnifiedReviewCandidates,
  type LeadWitness,
  type LeadWitnesses,
  type SealedEffectCase,
  type SourceOnlyCase,
  type SourceReviewExclusion,
  type SourceReviewFactsOfRun,
  type SourceReviewSubject,
  type WithholdsPriorJudgment,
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

/**
 * One attorney conversation's end: the raw `submit_verdict` arguments, or the exact failure. `submitted_after_live` is a
 * verdict whose conversation also sent live `kovo-run` requests: they are `post_run` observations handed to the
 * span-claim check apart from the probe, and never reach the thin wire or the observed denials (both fixed beforehand).
 */
export type AttorneyInvocation =
  | { readonly kind: 'submitted'; readonly args: unknown }
  | {
      readonly kind: 'submitted_after_live'
      readonly args: unknown
      readonly postRun: readonly PostRunExchange[]
    }
  | { readonly kind: 'failed'; readonly detail: string }

/** A conversation's end carrying the live exchanges it made (unchanged when it made none). */
export const settlePostRun = (
  invocation: AttorneyInvocation,
  postRun: readonly PostRunExchange[],
): AttorneyInvocation =>
  invocation.kind === 'submitted' && postRun.length > 0
    ? { kind: 'submitted_after_live', args: invocation.args, postRun }
    : invocation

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
      invocation: { kind: 'failed', detail },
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
 * check a would-be conviction passes (`unwired` only where no model client exists: offline replay, scripts).
 */
export interface AttorneyPort {
  readonly argue: (brief: AttorneyBrief, signal: AbortSignal) => Promise<AttorneyInvocation>
  readonly spanClaims: SpanClaimCheck
}

export interface Tier2JudgedPass {
  readonly repo: PinnedRepo
  readonly leads: readonly StoredVerificationLead[]
  /**
   * The sealed Kernel-Input Snapshot `lead.kisSnapshotId` names, or `null` when it cannot be read back (fail closed). The
   * pass asks once per witness: the lead itself, then the lead with each alternate witness id as its `kisSnapshotId`.
   */
  readonly snapshotOf: (lead: StoredVerificationLead) => KernelInputSnapshotV1 | null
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
  /** The host-sanitized operator `roleLabel` of a persona handle (`personaLabelOf`); `null` = none / withheld. */
  readonly personaLabelOf: (handle: string) => string | null
  /** What the attorney's `bash` reaches beyond its sandbox: it picks the system prompt's network sentence. */
  readonly network: AttorneyNetwork
  readonly record: (lead: StoredVerificationLead, verdict: JudgedAssessment) => void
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

export interface Tier2JudgedSummary {
  /** Every case the intake decided (stored leads and board leads). */
  readonly leads: number
  readonly judged: number
  readonly sourceEvidenced: number
  /** Leads still arguing when the pass signal aborted (their late verdicts are never persisted). */
  readonly wallExhausted: number
  /** Leads whose settlement threw (e.g. a store fault); siblings settle and persist independently. */
  readonly faulted: number
  readonly outcomes: Readonly<Record<string, number>>
  /** Every sealed effect that settled `abstain` before the wall, with its full detail (advisory telemetry). */
  readonly abstentions: readonly LeadAbstention[]
  readonly sourceAbstentions: readonly SourceAbstention[]
  /** The intake rows (`sourceLeadRef`) of every source-only case. */
  readonly sourceOnly: readonly string[]
  /** Conversations opened, and the most open at once (never above `lanes`). */
  readonly argued: number
  readonly peakSandboxes: number
  /** What the fresh-context span-claim check reported on would-be convictions. */
  readonly spanClaims: Readonly<Record<SpanClaimFinding['kind'], number>>
  /** Sealed cases per effect kind; `db_row`: those a DB sensor attested. */
  readonly effects: {
    readonly state_delta: number
    readonly disclosure: number
    readonly db_row: number
  }
}

const labelsOf = (draw: HostDraw): LabelPermutation => {
  const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
  return [a!, b!, c!]
}

/** The persisted evidence key of a kernel-reject lead's alternate distinct-object witnesses (`run-session-leads.ts`). */
export const ALTERNATE_WITNESSES_EVIDENCE_KEY = 'alternateKisSnapshotIds'

/** A lead's persisted alternate witness ids (`[]`: none, or evidence that is not a string array, fail closed). */
export function alternateWitnessIdsOf(lead: StoredVerificationLead): readonly string[] {
  const raw = lead.evidence[ALTERNATE_WITNESSES_EVIDENCE_KEY]
  return Array.isArray(raw) && raw.every((id): id is string => typeof id === 'string') ? raw : []
}

/** What this pass's acquittals are keyed on besides the case (an explore lead seals no capsule: its exchanges are). */
const acquittalScopeOf = ({ repo }: Tier2JudgedPass): AcquittalScope => ({
  intakeHeadSha: repo.intakeHeadSha,
  witnessIdsOf: lead =>
    lead.kisSnapshotId === null
      ? lead.exchangeIds
      : [lead.kisSnapshotId, ...alternateWitnessIdsOf(lead)],
})

/** The brief of one sealed case: a function of the case and the draw alone, so nothing withheld can reach it. */
export function briefOfCase(
  { doc, premise }: SealedEffectCase,
  call: {
    readonly leadId: string
    readonly network: AttorneyNetwork
    readonly labels: LabelPermutation
  },
): AttorneyBrief {
  const offer: VerdictOffer = { labels: call.labels, ...premise }
  return {
    leadId: call.leadId,
    system: defenseAttorneySystemPromptOf(call.network),
    caseFile: projectDefenseCaseFile(doc),
    verdictTool: submitVerdictTool(offer),
    ...offer,
  }
}

/** One case with its brief built, ready for its conversation. */
type BriefedCase = {
  readonly brief: AttorneyBrief
  /** The probe JSON the span-claim check reads (never part of the brief itself). */
  readonly probe: SpanClaimProbe | null
} & (
  | {
      readonly kind: 'sealed_effect'
      readonly lead: StoredVerificationLead
      readonly question: ReviewedQuestion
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
  /** Sealed effects first: a source-only case may wait for one, never the reverse. */
  readonly briefed: readonly BriefedCase[]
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

/** Build every brief BEFORE any call (one draw sequence, sealed effects first: a seeded replay is exact). */
function prepare(pass: Tier2JudgedPass, draw: HostDraw): PreparedPass {
  const { secrets, personaLabelOf, network } = pass
  const candidates = selectUnifiedReviewCandidates(
    {
      leads: pass.leads,
      witnessesOf: (lead): LeadWitnesses => {
        const own = pass.snapshotOf(lead)
        if (own === null) return { readable: [], complete: false }
        const ids = alternateWitnessIdsOf(lead)
        const alternates = ids.flatMap((kisSnapshotId): LeadWitness[] => {
          const snapshot = pass.snapshotOf({ ...lead, kisSnapshotId })
          return snapshot === null ? [] : [{ kisSnapshotId, snapshot }]
        })
        return {
          readable: [{ kisSnapshotId: lead.kisSnapshotId, snapshot: own }, ...alternates],
          complete: alternates.length === ids.length,
        }
      },
      observedDenialsOf: pass.observedDenialsOf,
      effects: pass.effects,
      secrets,
      personaLabelOf,
      source: pass.source,
    },
    draw,
  )
  const intake = withoutAcquitted(candidates, acquittalScopeOf(pass), pass.source.acquitted)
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
        const { lead, case: sealedCase, question } = entry
        sealed.push({
          kind: 'sealed_effect',
          lead,
          question,
          brief: briefOfCase(sealedCase, { leadId: lead.id, network, labels: labelsOf(draw) }),
          probe: spanClaimProbeOf(sealedCase.doc),
          effect: sealedCase.effect,
          bearing: sealedCase.bearing,
        })
        break
      }
      default:
        return assertNever(entry, 'ReviewIntake')
    }
  }
  const sources = sourceCases.map((sourceCase): SourceBrief => {
    const offer: VerdictOffer = { labels: labelsOf(draw), ...sourceCase.premise }
    const { caseFile, probe } = projectSourceCase(sourceCase, { secrets, draw, personaLabelOf })
    const leadId = sourceCase.subject.sourceLeadRef
    const system = sourceReviewerSystemPromptOf(network, offer.scope)
    const verdictTool = submitVerdictTool(offer)
    return {
      kind: 'source_only',
      case: sourceCase,
      brief: { leadId, system, caseFile, verdictTool, ...offer },
      probe,
    }
  })
  return { decided, briefed: [...sealed, ...sources] }
}

interface Conversation {
  readonly outcome: AttorneyOutcome
  readonly postRun: readonly PostRunExchange[]
}

/** One attorney conversation, decoded fail closed, with every citation resolved at the pinned intake commit. */
async function converse(pass: Tier2JudgedPass, brief: AttorneyBrief): Promise<Conversation> {
  let invocation: AttorneyInvocation
  try {
    invocation = await pass.attorney.argue(brief, pass.signal)
  } catch (err) {
    invocation = { kind: 'failed', detail: err instanceof Error ? err.message : String(err) }
  }
  if (invocation.kind === 'failed') return { outcome: invocation, postRun: [] }
  const postRun = invocation.kind === 'submitted_after_live' ? invocation.postRun : []
  const parse = decodeSubmitVerdict(invocation.args, brief)
  switch (parse.kind) {
    case 'malformed':
      return { outcome: { kind: 'malformed', parse }, postRun }
    case 'authority_rejected':
    case 'branch_fact_rejected':
      // The last call contradicted its own platform-global authority or executed-branch fact: no verdict was submitted.
      return { outcome: { kind: 'failed', detail: `${parse.reason}: ${parse.detail}` }, postRun }
    case 'parsed': {
      const checks = verifyCitedSpans(pass.liveness, pass.repo, parse.reply.citations)
      return { outcome: { kind: 'replied', reply: parse.reply, checks }, postRun }
    }
    default:
      return assertNever(parse, 'SubmitVerdictDecode')
  }
}

/** The fresh-context check of one would-be conviction's claims against its verified spans (fail closed on a fault). */
async function checkSpanClaims(
  pass: Tier2JudgedPass,
  check: Extract<SpanClaimCheck, { kind: 'model' }>,
  review: SpanClaimReview,
  scope: FactScope,
  reply: DefenseAttorneyReply,
  verified: readonly CitedSpan[],
  probe: SpanClaimProbe | null,
  postRun: readonly PostRunExchange[],
): Promise<SpanClaimFinding> {
  try {
    return await check.verify(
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
        probe,
        postRunExchanges: postRun.map(({ method, path, status }) => ({ method, path, status })),
      },
      pass.signal,
    )
  } catch (err) {
    return { kind: 'unverifiable', detail: err instanceof Error ? err.message : String(err) }
  }
}

type CountSpanClaim = (finding: SpanClaimFinding) => void

/** Settle one sealed effect: `judged` through the Tier 2 gate, then only on a `consistent` span-claim report. */
async function judge(
  pass: Tier2JudgedPass,
  { lead, question, brief, probe, effect, bearing }: SealedBrief,
  count: CountSpanClaim,
): Promise<LeadJudgedOutcome> {
  const { outcome, postRun } = await converse(pass, brief)
  const settled = settleTier2Assessment({
    operation: operationOf(lead),
    packetSha256: sha256Of(brief),
    outcome,
    thinWire: { kind: 'live_effect', effect, bearing },
  })
  const { spanClaims } = pass.attorney
  let verdict = settled
  if (settled.tier === 'judged' && outcome.kind === 'replied' && spanClaims.kind === 'model') {
    const review: SpanClaimReview = { kind: 'sealed_effect' }
    const { reply } = outcome
    const spans = settled.citedSpans
    const finding = await checkSpanClaims(
      pass,
      spanClaims,
      review,
      brief.scope,
      reply,
      spans,
      probe,
      postRun,
    )
    count(finding)
    if (finding.kind !== 'consistent')
      verdict = {
        tier: 'abstain',
        ciExitPolicy: 0,
        operation: settled.operation,
        reason: finding.kind === 'contradicted' ? 'span_claim_mismatch' : 'span_claim_check_failed',
        detail: finding.detail,
        packetSha256: settled.packetSha256,
      }
  }
  // The lead was already reported unsettled at the abort: a late verdict is never persisted behind the summary.
  if (pass.signal.aborted) return WALL_EXHAUSTED
  switch (verdict.tier) {
    case 'abstain': {
      const reply = outcome.kind === 'replied' ? outcome.reply : null
      const acquittalKey =
        verdict.reason === 'label_intentionally_open'
          ? sealedAcquittalKeyOf(acquittalScopeOf(pass), lead, question)
          : null
      return { kind: 'abstain', abstention: { lead, assessment: verdict, reply, acquittalKey } }
    }
    case 'judged':
      pass.record(lead, verdict)
      return { kind: 'judged' }
    default:
      return assertNever(verdict, 'Tier2Assessment')
  }
}

const intakeRefOf = ({ origin }: SourceOnlyCase): SourceEvidenceIntakeRef => {
  switch (origin.kind) {
    case 'board_lead':
      return { intakeSource: 'board_lead', wireWitness: null }
    case 'kernel_reject':
      return { intakeSource: 'kernel_reject_unreviewed', wireWitness: origin.witness }
    default:
      return assertNever(origin, 'SourceOnlyOrigin')
  }
}

/** Settle one source-only case, through the Tier 3 mint alone. */
async function reviewSource(
  pass: Tier2JudgedPass,
  { case: sourceCase, brief, probe }: SourceBrief,
  count: CountSpanClaim,
): Promise<LeadJudgedOutcome> {
  const { subject, vulnClass, premise, unproved } = sourceCase
  const { outcome, postRun } = await converse(pass, brief)
  const spanClaimOf = async (
    replied: Extract<AttorneyOutcome, { kind: 'replied' }>,
  ): Promise<SpanClaimFinding> => {
    const gap = replyGapOf(replied.reply, replied.checks)
    // The mint reports the reply's own gap; nothing is left to check.
    if ('reason' in gap) return { kind: 'unverifiable', detail: gap.reason }
    const { spanClaims } = pass.attorney
    if (spanClaims.kind === 'unwired') return { kind: 'unverifiable', detail: spanClaims.reason }
    const operation = `${subject.method.toUpperCase()} ${subject.pathTemplate}`
    const review: SpanClaimReview = { kind: 'source_only', operation }
    const { reply } = replied
    const { verified } = gap
    const finding = await checkSpanClaims(
      pass,
      spanClaims,
      review,
      brief.scope,
      reply,
      verified,
      probe,
      postRun,
    )
    count(finding)
    return finding
  }
  const settlement = settleSourceEvidencedVerdict({
    intake: intakeRefOf(sourceCase),
    vulnClass,
    operation: premise.operation,
    unproved,
    intakeCommitSha: pass.repo.intakeHeadSha,
    packetSha256: sha256Of(brief),
    outcome:
      outcome.kind === 'replied' ? { ...outcome, spanClaim: await spanClaimOf(outcome) } : outcome,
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
          ? sourceAcquittalKeyOf(acquittalScopeOf(pass), sourceCase)
          : null
      return { kind: 'source_abstain', abstention: { subject, settlement, reply, acquittalKey } }
    }
    default:
      return assertNever(settlement, 'SourceEvidenceSettlement')
  }
}

const WALL_EXHAUSTED: LeadJudgedOutcome = { kind: 'unsettled', reason: 'wall_exhausted' }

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

/** Argue every case, at most `lanes` at once (one fresh conversation per case, each settling on its own). */
export async function runTier2JudgedPass(pass: Tier2JudgedPass): Promise<Tier2JudgedSummary> {
  const { decided, briefed } = prepare(pass, hostDrawOf(pass.random))
  let onAbort = (): void => undefined
  const aborted = new Promise<LeadJudgedOutcome>(resolve => {
    onAbort = () => resolve(WALL_EXHAUSTED)
    if (pass.signal.aborted) onAbort()
    else pass.signal.addEventListener('abort', onAbort, { once: true })
  })
  let argued = 0
  let open = 0
  let peakSandboxes = 0
  const findings: SpanClaimFinding[] = []
  const count: CountSpanClaim = finding => void findings.push(finding)
  const inSandbox = async (run: () => Promise<LeadJudgedOutcome>): Promise<LeadJudgedOutcome> => {
    argued += 1
    open += 1
    peakSandboxes = Math.max(peakSandboxes, open)
    try {
      return await Promise.race([run(), aborted])
    } catch {
      return { kind: 'faulted', reason: 'lead_fault' }
    } finally {
      open -= 1
    }
  }
  // Sealed conversations. They are queued first, so every one is under way before a source-only case waits on it.
  const settling: { sealed: SealedBrief; outcome: Promise<LeadJudgedOutcome> }[] = []
  const argueOne = async (c: BriefedCase): Promise<LeadJudgedOutcome> => {
    switch (c.kind) {
      case 'sealed_effect': {
        const outcome = inSandbox(() => judge(pass, c, count))
        settling.push({ sealed: c, outcome })
        return outcome
      }
      case 'source_only': {
        const question = reviewedQuestionOf(c.case.vulnClass)
        const sameReview = await Promise.all(
          settling.flatMap(({ sealed, outcome }) =>
            answersQuestion(sealed.question, question) &&
            coversOperation(sealed.lead, c.case.subject)
              ? [outcome]
              : [],
          ),
        )
        if (pass.signal.aborted) return WALL_EXHAUSTED
        const reason = sealedExclusionOf(sameReview)
        if (reason !== null) return { kind: 'source_excluded', reason }
        return inSandbox(() => reviewSource(pass, c, count))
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
  const outcomes: Record<string, number> = {}
  for (const o of settled) outcomes[outcomeKey(o)] = (outcomes[outcomeKey(o)] ?? 0) + 1
  const effectCount = (hit: (e: SealedEffectCase['effect']) => boolean): number =>
    briefed.filter(c => c.kind === 'sealed_effect' && hit(c.effect)).length
  const claimsOf = (kind: SpanClaimFinding['kind']): number =>
    findings.filter(f => f.kind === kind).length
  const countOf = (kind: LeadJudgedOutcome['kind']): number =>
    settled.filter(o => o.kind === kind).length
  return {
    leads: settled.length,
    judged: countOf('judged'),
    sourceEvidenced: countOf('source_evidenced'),
    wallExhausted: countOf('unsettled'),
    faulted: countOf('faulted'),
    outcomes,
    abstentions: settled.flatMap(o => (o.kind === 'abstain' ? [o.abstention] : [])),
    sourceAbstentions: settled.flatMap(o => (o.kind === 'source_abstain' ? [o.abstention] : [])),
    sourceOnly: briefed.flatMap(c =>
      c.kind === 'source_only' ? [c.case.subject.sourceLeadRef] : [],
    ),
    argued,
    peakSandboxes,
    spanClaims: {
      consistent: claimsOf('consistent'),
      contradicted: claimsOf('contradicted'),
      unverifiable: claimsOf('unverifiable'),
    },
    effects: {
      state_delta: effectCount(e => e.kind === 'state_delta'),
      disclosure: effectCount(e => e.kind === 'disclosure'),
      db_row: effectCount(e => e.kind === 'state_delta' && e.plane === 'db_row'),
    },
  }
}
