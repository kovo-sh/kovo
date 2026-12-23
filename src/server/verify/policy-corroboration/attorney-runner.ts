/**
 * The Tier 2 Judged pass over open `verification_leads`, pure over its ports (the live run close and the offline
 * trajectory replay drive the SAME function; only the `AttorneyPort` differs).
 *
 * Per lead, the host:
 *   1. projects the blinded case file from the lead's sealed Kernel-Input Snapshot plus the host-recorded
 *      same-origin observed denials (`observedDenialsOf`, raw broker wire facts) (`case-file.ts`);
 *   2. draws the per-call `submit_verdict` label permutation (`host-draw.ts`);
 *   3. hands the brief to ONE attorney conversation per lead. A lead carrying distinct-object alternate witnesses
 *      (`alternateWitnessIdsOf`) is argued on exactly ONE witness, picked `$0` by host wire facts (a witness whose
 *      probed object the probe actor was observed refused on a sibling route first, `probeObjectSiblingDenied`,
 *      attempt order otherwise): an endpoint whose witness settled `abstain.label_intentionally_open` is never
 *      re-argued on another draw (no multi-draw conviction fishing). Every lead runs concurrently; the pass is
 *      bounded only by the registered `TIER2_JUDGED_BUDGET` (`maxCalls` leads) and the run's `maxDurationMs` wall (through the caller's
 *      `signal`): no per-lead step, turn or call cap exists here. Each lead settles on its own: a lead still arguing
 *      when the wall aborts is `unsettled.wall_exhausted`, a lead whose settlement throws is `faulted.lead_fault`, and
 *      neither erases a sibling's already persisted verdict (the pass itself resolves at the abort);
 *   4. decodes the `submit_verdict` arguments fail closed, resolves every citation at the pinned intake commit
 *      (`git show <intakeHeadSha>:<path>`, universal lexical liveness), and settles `judged` / `abstain`;
 *   5. before a `judged` settles, runs the port's fresh-context span-claim check (`span-claim-check.ts`) over ONLY the
 *      attorney's factual assertions, the masked lines of its cited spans, the probe JSON and its post-run requests:
 *      anything but a `consistent` report abstains `label_insufficient_evidence` (an `unwired` check, offline replay, skips it).
 * Only `judged` is recorded (`policy_corroborated_assessments`, `ciExitPolicy: 0`); every `abstain` is returned with
 * its full detail on the summary (`abstentions`, advisory telemetry for the caller); nothing here writes `findings`,
 * reaches the kernel, or changes a confirmed count or CI exit code.
 */
import { createHash } from 'node:crypto'
import type { NamedSecret } from '../../redact.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { KernelInputSnapshotV1 } from '../replay/kernel-input-snapshot.ts'
import {
  defenseCaseDocOf,
  defenseAttorneySystemPromptOf,
  type AttorneyNetwork,
  projectDefenseCaseFile,
  type ObservedDenialFact,
  probeObjectSiblingDenied,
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
} from './submit-verdict.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
  type AbstainAssessment,
  type AttorneyOutcome,
  type DefenseAttorneyReply,
  type JudgedAssessment,
  type LabelPermutation,
} from './verdict.ts'
import { statePollutionOf } from './state-pollution.ts'
import { checkTier2WireGate, type Tier2WireGateResult } from './wire-gate.ts'

/** The attorney's ENTIRE input: the shared system prompt, the case file, and this call's verdict tool. */
export interface AttorneyBrief {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  readonly verdictTool: SubmitVerdictToolSchema
  /** The label permutation `verdictTool` offers (the decoder's allowlist). */
  readonly labels: LabelPermutation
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
  const parse = decodeSubmitVerdict(args, brief.labels)
  return parse.kind === 'parsed'
    ? { kind: 'accepted', invocation: { kind: 'submitted', args } }
    : {
        kind: 'rejected',
        toolResult: submitVerdictRejectionText(parse, brief.labels),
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
  /** The host-sanitized operator `roleLabel` of a persona handle (`personaLabelOf`); `null` = none / withheld. */
  readonly personaLabelOf: (handle: string) => string | null
  /** What the attorney's `bash` reaches beyond its sandbox: it picks the system prompt's network sentence. */
  readonly network: AttorneyNetwork
  readonly record: (lead: StoredVerificationLead, verdict: JudgedAssessment) => void
  readonly attorney: AttorneyPort
  readonly liveness: SourceLiveness
  readonly random: HostRandomSource
  readonly secrets: readonly NamedSecret[]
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

/** One witness's attorney brief plus the probe JSON its span-claim check reads (never part of the brief itself). */
interface WitnessBrief {
  readonly brief: AttorneyBrief
  readonly probe: SpanClaimProbe | null
  /** The `$0` host wire gate over this witness snapshot: a refusal abstains before any attorney call. */
  readonly wireGate: Tier2WireGateResult
}

type PreparedLead =
  | {
      readonly kind: 'briefed'
      readonly lead: StoredVerificationLead
      /** The ONE witness argued for this lead (the top-ranked one). */
      readonly witness: WitnessBrief
    }
  | { readonly kind: 'suspected'; readonly lead: StoredVerificationLead }

/** Build every brief BEFORE any call (one draw sequence in lead order: a seeded replay is exact). */
function prepare(pass: Tier2JudgedPass, draw: HostDraw): PreparedLead[] {
  return pass.leads.map(lead => {
    const snapshot = pass.snapshotOf(lead)
    if (snapshot === null) return { kind: 'suspected', lead }
    const observedDenials = pass.observedDenialsOf(lead)
    const alternates = alternateWitnessIdsOf(lead).flatMap(kisSnapshotId => {
      const alt = pass.snapshotOf({ ...lead, kisSnapshotId })
      return alt === null ? [] : [alt]
    })
    // Stable: the first sibling-denied witness, else the lead's own witness (attempt order).
    const witnesses = [snapshot, ...alternates]
    const deniedWitness = witnesses.find(s => probeObjectSiblingDenied(observedDenials, s, lead))
    // One polluted witness taints the lead: a cleaner attempt on the same operation never argues around it.
    const polluted = witnesses.find(s => statePollutionOf(s) !== null)
    const witness = polluted ?? deniedWitness ?? snapshot
    const doc = defenseCaseDocOf({
      lead,
      snapshot: witness,
      secrets: pass.secrets,
      draw,
      observedDenials,
      personaLabelOf: pass.personaLabelOf,
    })
    const labels = labelsOf(draw)
    return {
      kind: 'briefed',
      lead,
      witness: {
        brief: {
          leadId: lead.id,
          system: defenseAttorneySystemPromptOf(pass.network),
          caseFile: projectDefenseCaseFile(doc),
          verdictTool: submitVerdictTool(labels),
          labels,
        },
        probe: spanClaimProbeOf(doc),
        wireGate: checkTier2WireGate(
          witness,
          deniedWitness === undefined ? 'not_observed' : 'probed_object_refused',
        ),
      },
    }
  })
}

/**
 * The fresh-context span-claim gate on a would-be `judged` verdict: only a `consistent` report keeps it; a
 * contradiction, an undecodable report or a check fault abstains `label_insufficient_evidence` (fail closed).
 */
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
        citedSpans: verdict.citedSpans.map(span => ({
          path: span.path,
          startLine: span.startLine,
          endLine: span.endLine,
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
    reason: 'label_insufficient_evidence',
    detail: `INSUFFICIENT_EVIDENCE: span_claim_${finding.kind}: ${finding.detail}`,
    packetSha256: verdict.packetSha256,
  }
}

async function judge(
  pass: Tier2JudgedPass,
  lead: StoredVerificationLead,
  witness: WitnessBrief,
): Promise<LeadJudgedOutcome> {
  const { brief } = witness
  const packetSha256 = createHash('sha256').update(JSON.stringify(brief)).digest('hex')
  const operation = `${lead.method.toUpperCase()} ${lead.pathTemplate}`
  const { wireGate } = witness
  if (!wireGate.ok) {
    // `$0`: the recorded wire cannot carry the restriction claim, so no attorney conversation is opened.
    const assessment: AbstainAssessment = {
      tier: 'abstain',
      ciExitPolicy: 0,
      operation,
      reason: wireGate.reason,
      detail: wireGate.detail,
      packetSha256,
    }
    return { kind: 'abstain', abstention: { lead, assessment, reply: null } }
  }
  let invocation: AttorneyInvocation
  try {
    invocation = await pass.attorney.argue(brief, pass.signal)
  } catch (err) {
    invocation = { kind: 'failed', detail: err instanceof Error ? err.message : String(err) }
  }
  let outcome: AttorneyOutcome
  if (invocation.kind === 'failed') outcome = { kind: 'failed', detail: invocation.detail }
  else {
    const parse = decodeSubmitVerdict(invocation.args, brief.labels)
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
  const settled = settleTier2Assessment({ operation, packetSha256, outcome, wireGate })
  const verdict =
    settled.tier === 'judged' && outcome.kind === 'replied'
      ? await spanClaimGated(
          pass,
          settled,
          outcome.reply,
          witness.probe,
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
    case 'suspected':
    case 'unsettled':
    case 'faulted':
      return `${o.kind}.${o.reason}`
    default:
      return assertNever(o, 'LeadJudgedOutcome')
  }
}

/** Corroborate every lead concurrently (one fresh attorney conversation per lead, each settling on its own). */
export async function runTier2JudgedPass(pass: Tier2JudgedPass): Promise<Tier2JudgedSummary> {
  const prepared = prepare(pass, hostDrawOf(pass.random))
  let onAbort = (): void => undefined
  const aborted = new Promise<LeadJudgedOutcome>(resolve => {
    onAbort = () => resolve(WALL_EXHAUSTED)
    if (pass.signal.aborted) onAbort()
    else pass.signal.addEventListener('abort', onAbort, { once: true })
  })
  let results: PromiseSettledResult<LeadJudgedOutcome>[]
  try {
    results = await Promise.allSettled(
      prepared.map(p =>
        p.kind === 'suspected'
          ? Promise.resolve<LeadJudgedOutcome>({ kind: 'suspected', reason: 'snapshot_unresolved' })
          : Promise.race([judge(pass, p.lead, p.witness), aborted]),
      ),
    )
  } finally {
    pass.signal.removeEventListener('abort', onAbort)
  }
  const settled = results.map((r): LeadJudgedOutcome =>
    r.status === 'fulfilled' ? r.value : { kind: 'faulted', reason: 'lead_fault' },
  )
  const outcomes: Record<string, number> = {}
  for (const o of settled) outcomes[outcomeKey(o)] = (outcomes[outcomeKey(o)] ?? 0) + 1
  return {
    leads: prepared.length,
    judged: settled.filter(o => o.kind === 'judged').length,
    wallExhausted: settled.filter(o => o.kind === 'unsettled').length,
    faulted: settled.filter(o => o.kind === 'faulted').length,
    outcomes,
    abstentions: settled.flatMap(o => (o.kind === 'abstain' ? [o.abstention] : [])),
  }
}
