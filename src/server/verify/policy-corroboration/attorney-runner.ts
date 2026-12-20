/**
 * The Tier 2 Judged pass over open `verification_leads`, pure over its ports (the live run close and the offline
 * trajectory replay drive the SAME function; only the `AttorneyPort` differs).
 *
 * Per lead, the host:
 *   1. projects the blinded case file from the lead's sealed Kernel-Input Snapshot plus the host-recorded
 *      same-origin observed denials (`observedDenialsOf`, raw broker wire facts) (`case-file.ts`);
 *   2. draws the per-call `submit_verdict` label permutation (`host-draw.ts`);
 *   3. hands the brief to ONE attorney conversation. Every lead runs concurrently; the pass is bounded only by the
 *      registered `TIER2_JUDGED_BUDGET` (`maxCalls` leads) and the run's `maxDurationMs` wall (through the caller's
 *      `signal`): no per-lead step, turn or call cap exists here. Each lead settles on its own: a lead still arguing
 *      when the wall aborts is `unsettled.wall_exhausted`, a lead whose settlement throws is `faulted.lead_fault`, and
 *      neither erases a sibling's already persisted verdict (the pass itself resolves at the abort);
 *   4. decodes the `submit_verdict` arguments fail closed, resolves every citation at the pinned intake commit
 *      (`git show <intakeHeadSha>:<path>`, universal lexical liveness), and settles `judged` / `abstain`.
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
} from './case-file.ts'
import { hostDrawOf, shuffled, type HostDraw, type HostRandomSource } from './host-draw.ts'
import type { PinnedRepo, SourceLiveness } from './span-attestor.ts'
import { verifyCitedSpans } from './span-attestor.ts'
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

/** The attorney's ENTIRE input: the shared system prompt, the case file, and this call's verdict tool. */
export interface AttorneyBrief {
  readonly leadId: string
  readonly system: string
  readonly caseFile: string
  readonly verdictTool: SubmitVerdictToolSchema
  /** The label permutation `verdictTool` offers (the decoder's allowlist). */
  readonly labels: LabelPermutation
}

/** One attorney conversation's end: the raw `submit_verdict` arguments, or the exact failure. */
export type AttorneyInvocation =
  | { readonly kind: 'submitted'; readonly args: unknown }
  | { readonly kind: 'failed'; readonly detail: string }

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

/** The injected attorney: every `argue` call is one fresh, isolated conversation. */
export interface AttorneyPort {
  readonly argue: (brief: AttorneyBrief, signal: AbortSignal) => Promise<AttorneyInvocation>
}

export interface Tier2JudgedPass {
  readonly repo: PinnedRepo
  readonly leads: readonly StoredVerificationLead[]
  /** The lead's sealed Kernel-Input Snapshot (`kisSnapshotId`), or `null` when it cannot be read back (fail closed). */
  readonly snapshotOf: (lead: StoredVerificationLead) => KernelInputSnapshotV1 | null
  /**
   * Host-recorded denials on the lead's origin (sibling routes only, never the lead's own operation): a persona
   * refused 401/403/404 where another persona was served 2xx on the same route template. `[]` when none.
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

type PreparedLead =
  | {
      readonly kind: 'briefed'
      readonly lead: StoredVerificationLead
      readonly brief: AttorneyBrief
    }
  | { readonly kind: 'suspected'; readonly lead: StoredVerificationLead }

/** Build every brief BEFORE any call (one draw sequence in lead order: a seeded replay is exact). */
function prepare(pass: Tier2JudgedPass, draw: HostDraw): PreparedLead[] {
  return pass.leads.map(lead => {
    const snapshot = pass.snapshotOf(lead)
    if (snapshot === null) return { kind: 'suspected', lead }
    const doc = defenseCaseDocOf({
      lead,
      snapshot,
      secrets: pass.secrets,
      draw,
      observedDenials: pass.observedDenialsOf(lead),
      personaLabelOf: pass.personaLabelOf,
    })
    const labels = labelsOf(draw)
    const brief: AttorneyBrief = {
      leadId: lead.id,
      system: defenseAttorneySystemPromptOf(pass.network),
      caseFile: projectDefenseCaseFile(doc),
      verdictTool: submitVerdictTool(labels),
      labels,
    }
    return { kind: 'briefed', lead, brief }
  })
}

async function judge(
  pass: Tier2JudgedPass,
  p: Extract<PreparedLead, { kind: 'briefed' }>,
): Promise<LeadJudgedOutcome> {
  const packetSha256 = createHash('sha256').update(JSON.stringify(p.brief)).digest('hex')
  let invocation: AttorneyInvocation
  try {
    invocation = await pass.attorney.argue(p.brief, pass.signal)
  } catch (err) {
    invocation = { kind: 'failed', detail: err instanceof Error ? err.message : String(err) }
  }
  let outcome: AttorneyOutcome
  if (invocation.kind === 'failed') outcome = { kind: 'failed', detail: invocation.detail }
  else {
    const parse = decodeSubmitVerdict(invocation.args, p.brief.labels)
    switch (parse.kind) {
      case 'malformed':
        outcome = { kind: 'malformed', parse }
        break
      case 'authority_rejected':
        // The last call contradicted its own platform-global authority fact: no verdict was submitted.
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
  const operation = `${p.lead.method.toUpperCase()} ${p.lead.pathTemplate}`
  const verdict = settleTier2Assessment({ operation, packetSha256, outcome })
  // The lead was already reported unsettled at the abort: a late verdict is never persisted behind the summary.
  if (pass.signal.aborted) return WALL_EXHAUSTED
  switch (verdict.tier) {
    case 'abstain':
      return {
        kind: 'abstain',
        abstention: {
          lead: p.lead,
          assessment: verdict,
          reply: outcome.kind === 'replied' ? outcome.reply : null,
        },
      }
    case 'judged':
      pass.record(p.lead, verdict)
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
          : Promise.race([judge(pass, p), aborted]),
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
