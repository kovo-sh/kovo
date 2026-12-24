/**
 * The Tier 2 Judged pass over open `verification_leads`, pure over its ports (the live run close and the offline
 * trajectory replay drive the SAME function; only the `AttorneyPort` differs).
 *
 * Per lead, the host:
 *   1. decides at `$0` what review the lead earns (`unified-intake.ts`): a sealed LIVE effect is argued here, a probe that
 *      was only `served` is left to the source review (`source_only`), and a vetoed one is refused;
 *   2. projects the blinded case file from the ONE witness picked by host wire facts (an endpoint whose witness settled
 *      `abstain.label_intentionally_open` is never re-argued on another draw: no multi-draw conviction fishing) and
 *      draws the per-call `submit_verdict` label permutation (`host-draw.ts`);
 *   3. hands the brief to ONE attorney conversation. At most `lanes` conversations (one sandbox each) are open at once:
 *      the dedicated-mount path of the sandbox pool has no bound of its own. No per-lead step, turn or call cap exists;
 *      the pass ends at the caller's `signal` (its registered wall). Each lead settles on its own: a lead still arguing
 *      or still waiting when the wall aborts is `unsettled.wall_exhausted`, a lead whose settlement throws is
 *      `faulted.lead_fault`, and neither erases a sibling's already persisted verdict;
 *   4. decodes the `submit_verdict` arguments fail closed, resolves every citation at the pinned intake commit
 *      (`git show <intakeHeadSha>:<path>`, universal lexical liveness), and settles `judged` / `abstain`;
 *   5. before a `judged` settles, runs the port's fresh-context span-claim check (`span-claim-check.ts`) over ONLY the
 *      attorney's factual assertions, the masked lines of its cited spans, the probe JSON and its post-run requests:
 *      a contradiction abstains `span_claim_mismatch`, no usable report `span_claim_check_failed` (an `unwired` check,
 *      offline replay, skips it).
 * Only `judged` is recorded (`policy_corroborated_assessments`, `ciExitPolicy: 0`); every `abstain` is returned with
 * its full detail on the summary (`abstentions`, advisory telemetry for the caller); nothing here writes `findings`,
 * reaches the kernel, or changes a confirmed count or CI exit code.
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
import type { PinnedRepo, SourceLiveness } from './span-attestor.ts'
import { maskedSpanText, verifyCitedSpans } from './span-attestor.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheck,
  type SpanClaimFinding,
  type SpanClaimProbe,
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
  settleTier2Assessment,
  thinWireGapOf,
  type AbstainAssessment,
  type AttorneyOutcome,
  type DefenseAttorneyReply,
  type JudgedAssessment,
  type LabelPermutation,
} from './verdict.ts'
import type { SealedEffectSource, ThinWireSettlement } from './thin-wire-effect.ts'
import {
  selectUnifiedReviewCandidates,
  type ReviewIntake,
  type SealedEffectCase,
} from './unified-intake.ts'

/**
 * The attorney's ENTIRE input: the shared system prompt, the case file, and this call's verdict tool. The
 * `VerdictOffer` half (label order, fact scope, decoded operation) is what the decoder checks the call against.
 */
export interface AttorneyBrief extends VerdictOffer {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  readonly verdictTool: SubmitVerdictToolSchema
}

/**
 * One attorney conversation's end: the raw `submit_verdict` arguments, or the exact failure. `submitted_after_live` is a
 * verdict whose conversation also sent live `kovo-run` requests: they are `post_run` observations handed to the
 * span-claim check apart from the probe, and never reach the wire gate or the observed denials (both fixed beforehand).
 */
export type AttorneyInvocation =
  | { readonly kind: 'submitted'; readonly args: unknown }
  | {
      readonly kind: 'submitted_after_live'
      readonly args: unknown
      readonly postRun: readonly PostRunExchange[]
    }
  | { readonly kind: 'failed'; readonly detail: string }

/** A Tier 2 conversation's end carrying the live exchanges it made (unchanged when it made none). */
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
 * check a would-be `judged` verdict passes (`unwired` only where no model client exists: offline replay, scripts).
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
}

export type LeadJudgedOutcome =
  | { readonly kind: 'judged' }
  | { readonly kind: 'abstain'; readonly abstention: LeadAbstention }
  /** No live effect was sealed: left to the source review, which settles only through the Tier 3 mint. */
  | { readonly kind: 'source_only'; readonly leadId: string }
  | { readonly kind: 'suspected'; readonly reason: 'snapshot_unresolved' }
  | { readonly kind: 'unsettled'; readonly reason: 'wall_exhausted' }
  | { readonly kind: 'faulted'; readonly reason: 'lead_fault' }

export interface Tier2JudgedSummary {
  readonly leads: number
  readonly judged: number
  /** Leads still arguing when the pass signal aborted (their late verdicts are never persisted). */
  readonly wallExhausted: number
  /** Leads whose settlement threw (e.g. a store fault); siblings settle and persist independently. */
  readonly faulted: number
  readonly outcomes: Readonly<Record<string, number>>
  /** Every lead that settled `abstain` before the wall, with its full detail (advisory telemetry, never a finding). */
  readonly abstentions: readonly LeadAbstention[]
  /** Leads the wire shows no live effect for (`effect_served_only`): the source review's intake. */
  readonly sourceOnly: readonly string[]
  /** Conversations opened, and the most open at once (never above `lanes`). */
  readonly argued: number
  readonly peakSandboxes: number
  /** Argued leads per sealed effect kind; `db_row`: those a DB sensor attested. */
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

/** One lead ready to settle: argued, or already decided at `$0`. */
type PreparedLead =
  | {
      readonly kind: 'briefed'
      readonly lead: StoredVerificationLead
      readonly brief: AttorneyBrief
      /** The probe JSON the span-claim check reads (never part of the brief itself). */
      readonly probe: SpanClaimProbe | null
      readonly effect: SealedEffectCase['effect']
      readonly bearing: SealedEffectCase['bearing']
    }
  | {
      readonly kind: 'decided'
      readonly lead: StoredVerificationLead
      readonly outcome: LeadJudgedOutcome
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
  return { kind: 'abstain', abstention: { lead, assessment, reply: null } }
}

const operationOf = (lead: StoredVerificationLead): string =>
  `${lead.method.toUpperCase()} ${lead.pathTemplate}`
const sha256Of = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

/** Build every brief BEFORE any call (one draw sequence in lead order: a seeded replay is exact). */
function prepare(pass: Tier2JudgedPass, draw: HostDraw): PreparedLead[] {
  const intake = selectUnifiedReviewCandidates(
    {
      leads: pass.leads,
      witnessesOf: lead => {
        const own = pass.snapshotOf(lead)
        if (own === null) return []
        const alternates = alternateWitnessIdsOf(lead).flatMap(kisSnapshotId => {
          const alt = pass.snapshotOf({ ...lead, kisSnapshotId })
          return alt === null ? [] : [alt]
        })
        return [own, ...alternates]
      },
      observedDenialsOf: pass.observedDenialsOf,
      effects: pass.effects,
      secrets: pass.secrets,
      personaLabelOf: pass.personaLabelOf,
    },
    draw,
  )
  return intake.map((entry: ReviewIntake): PreparedLead => {
    const { lead } = entry
    const decided = (outcome: LeadJudgedOutcome): PreparedLead => ({
      kind: 'decided',
      lead,
      outcome,
    })
    switch (entry.kind) {
      case 'snapshot_unresolved':
        return decided({ kind: 'suspected', reason: 'snapshot_unresolved' })
      case 'refused':
        return decided(refusedOutcome(lead, entry.refusal))
      case 'review':
        break
      default:
        return assertNever(entry, 'ReviewIntake')
    }
    const { case: reviewCase } = entry
    switch (reviewCase.kind) {
      case 'source_only':
        return decided({ kind: 'source_only', leadId: lead.id })
      case 'sealed_effect':
        return {
          kind: 'briefed',
          lead,
          brief: briefOfCase(reviewCase, {
            leadId: lead.id,
            network: pass.network,
            labels: labelsOf(draw),
          }),
          probe: spanClaimProbeOf(reviewCase.doc),
          effect: reviewCase.effect,
          bearing: reviewCase.bearing,
        }
      default:
        return assertNever(reviewCase, 'ReviewCase')
    }
  })
}

/** The fresh-context span-claim gate on a would-be `judged` verdict: only a `consistent` report keeps it (fail closed). */
async function spanClaimGated(
  pass: Tier2JudgedPass,
  verdict: JudgedAssessment,
  reply: DefenseAttorneyReply,
  probe: SpanClaimProbe | null,
  postRun: readonly PostRunExchange[],
): Promise<JudgedAssessment | AbstainAssessment> {
  const check = pass.attorney.spanClaims
  switch (check.kind) {
    case 'unwired':
      return verdict
    case 'model':
      break
    default:
      return assertNever(check, 'SpanClaimCheck')
  }
  let finding: SpanClaimFinding
  try {
    finding = await check.verify(
      {
        violationCase: reply.violationCase,
        steelmanDefense: reply.steelmanDefense,
        platformGlobalAuthority: reply.platformGlobalAuthority,
        executedBranchData: reply.executedBranchData,
        executedBranchPolicy: reply.executedBranchPolicy,
        restrictionBasis: reply.restrictionBasis,
        requirementBasis: reply.requirementBasis,
        // Index-aligned: a judged verdict verified every citation of the reply, in order.
        citedSpans: verdict.citedSpans.map((span, i) => ({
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
    finding = { kind: 'unverifiable', detail: err instanceof Error ? err.message : String(err) }
  }
  if (finding.kind === 'consistent') return verdict
  return {
    tier: 'abstain',
    ciExitPolicy: 0,
    operation: verdict.operation,
    reason: finding.kind === 'contradicted' ? 'span_claim_mismatch' : 'span_claim_check_failed',
    detail: finding.detail,
    packetSha256: verdict.packetSha256,
  }
}

async function judge(
  pass: Tier2JudgedPass,
  { lead, brief, probe, effect, bearing }: Extract<PreparedLead, { readonly kind: 'briefed' }>,
): Promise<LeadJudgedOutcome> {
  const packetSha256 = sha256Of(brief)
  const operation = operationOf(lead)
  let invocation: AttorneyInvocation
  try {
    invocation = await pass.attorney.argue(brief, pass.signal)
  } catch (err) {
    invocation = { kind: 'failed', detail: err instanceof Error ? err.message : String(err) }
  }
  let outcome: AttorneyOutcome
  if (invocation.kind === 'failed') outcome = { kind: 'failed', detail: invocation.detail }
  else {
    const parse = decodeSubmitVerdict(invocation.args, brief)
    switch (parse.kind) {
      case 'malformed':
        outcome = { kind: 'malformed', parse }
        break
      case 'authority_rejected':
      case 'branch_fact_rejected':
        // The last call contradicted its own platform-global authority or executed-branch fact: no verdict was submitted.
        outcome = { kind: 'failed', detail: `${parse.reason}: ${parse.detail}` }
        break
      case 'parsed':
        outcome = {
          kind: 'replied',
          reply: parse.reply,
          checks: verifyCitedSpans(pass.liveness, pass.repo, parse.reply.citations),
        }
        break
      default:
        return assertNever(parse, 'SubmitVerdictDecode')
    }
  }
  const settled = settleTier2Assessment({
    operation,
    packetSha256,
    outcome,
    thinWire: { kind: 'live_effect', effect, bearing },
  })
  const verdict =
    settled.tier === 'judged' && outcome.kind === 'replied'
      ? await spanClaimGated(
          pass,
          settled,
          outcome.reply,
          probe,
          invocation.kind === 'submitted_after_live' ? invocation.postRun : [],
        )
      : settled
  // The lead was already reported unsettled at the abort: a late verdict is never persisted behind the summary.
  if (pass.signal.aborted) return WALL_EXHAUSTED
  switch (verdict.tier) {
    case 'abstain':
      return {
        kind: 'abstain',
        abstention: {
          lead: lead,
          assessment: verdict,
          reply: outcome.kind === 'replied' ? outcome.reply : null,
        },
      }
    case 'judged':
      pass.record(lead, verdict)
      return { kind: 'judged' }
    default:
      return assertNever(verdict, 'Tier2Assessment')
  }
}

const WALL_EXHAUSTED: LeadJudgedOutcome = { kind: 'unsettled', reason: 'wall_exhausted' }

const outcomeKey = (o: LeadJudgedOutcome): string => {
  switch (o.kind) {
    case 'judged':
      return 'judged'
    case 'abstain':
      return `abstain.${o.abstention.assessment.reason}`
    case 'source_only':
      return 'source_only'
    case 'suspected':
    case 'unsettled':
    case 'faulted':
      return `${o.kind}.${o.reason}`
    default:
      return assertNever(o, 'LeadJudgedOutcome')
  }
}

/** Argue every live-effect lead, at most `lanes` at once (one fresh conversation per lead, each settling on its own). */
export async function runTier2JudgedPass(pass: Tier2JudgedPass): Promise<Tier2JudgedSummary> {
  const prepared = prepare(pass, hostDrawOf(pass.random))
  const briefed = prepared.flatMap(p => (p.kind === 'briefed' ? [p] : []))
  let onAbort = (): void => undefined
  const aborted = new Promise<LeadJudgedOutcome>(resolve => {
    onAbort = () => resolve(WALL_EXHAUSTED)
    if (pass.signal.aborted) onAbort()
    else pass.signal.addEventListener('abort', onAbort, { once: true })
  })
  let argued = 0
  let open = 0
  let peakSandboxes = 0
  const argueOne = async (p: (typeof briefed)[number]): Promise<LeadJudgedOutcome> => {
    argued += 1
    open += 1
    peakSandboxes = Math.max(peakSandboxes, open)
    try {
      return await Promise.race([judge(pass, p), aborted])
    } catch {
      return { kind: 'faulted', reason: 'lead_fault' }
    } finally {
      open -= 1
    }
  }
  const outcomeOf = new Map<PreparedLead, LeadJudgedOutcome>()
  try {
    const results = await runBoundedParallel(briefed, pass.lanes, argueOne, {
      signal: pass.signal,
    })
    // `argueOne` never rejects, so a failed record is a lead the abort kept from starting.
    results.forEach((r, i) => outcomeOf.set(briefed[i]!, r.ok ? r.value : WALL_EXHAUSTED))
  } finally {
    pass.signal.removeEventListener('abort', onAbort)
  }
  const settled = prepared.map(p => (p.kind === 'decided' ? p.outcome : outcomeOf.get(p)!))
  const outcomes: Record<string, number> = {}
  for (const o of settled) outcomes[outcomeKey(o)] = (outcomes[outcomeKey(o)] ?? 0) + 1
  const effectCount = (hit: (e: SealedEffectCase['effect']) => boolean): number =>
    briefed.filter(p => hit(p.effect)).length
  return {
    leads: prepared.length,
    judged: settled.filter(o => o.kind === 'judged').length,
    wallExhausted: settled.filter(o => o.kind === 'unsettled').length,
    faulted: settled.filter(o => o.kind === 'faulted').length,
    outcomes,
    abstentions: settled.flatMap(o => (o.kind === 'abstain' ? [o.abstention] : [])),
    sourceOnly: settled.flatMap(o => (o.kind === 'source_only' ? [o.leadId] : [])),
    argued,
    peakSandboxes,
    effects: {
      state_delta: effectCount(e => e.kind === 'state_delta'),
      disclosure: effectCount(e => e.kind === 'disclosure'),
      db_row: effectCount(e => e.kind === 'state_delta' && e.plane === 'db_row'),
    },
  }
}
