#!/usr/bin/env node
/**
 * Wave-0 Step 1 falsifier (`~$2` live, `$0` with `--dry-run`): the REAL multi-turn Tier 2 reviewer over stratified
 * decoys and violations, on the DeepSeek Flash scan profile. It is a screening eval, never a merge gate.
 *
 * Every case runs the production path: sealed fixture capsule -> `selectWireLeads` -> blinded case file ->
 * `bindPinnedRepoReviewer` (`/repos` = the staged intake commit, read-only; `bash` + `submit_verdict`) ->
 * `createVerdictSubmissions` -> intake-commit span attestation -> `settleTier2Assessment` -> the live span-claim check in
 * `model` mode. The one difference from a run close: the `$0` wire gate is RECORDED instead of applied, so one
 * conversation yields both counts: `bypassed` (every case reaches the reviewer) and `gateOn` (a conviction counts only
 * when the production gate would have let the lead through).
 *
 * Two arms on identical cases:
 *   basis_enum  production prompt, tool and span-claim check (`restrictionBasis` enum);
 *   enum_free   the same texts with every `restrictionBasis` rule cut (`cut` / `swap` fail when production text drifts).
 *
 * Strata: `g4_open` (the 89 open-by-design decoys), `write_decoy` (that corpus's `write-decoys/` root),
 * `g4_violation`, and from `--real-corpus <root>` (a private corpus of the same `apps/` + `cases/` layout)
 * `real_target_decoy` and `blocked_critical_high`. `wire_write_accepted_no_readback` (a 2xx write with no recorded state
 * delta) is measured across all of them as its own cut. A stratum below its Gate G1 size is `incomplete`, never a pass,
 * and so is any unanswered conversation: a silent model convicts nothing.
 *
 *   node scripts/flash-dx-evals/unified-tier2-stratified-fp.mts --dry-run [--real-corpus <root>] [--json]
 *   node scripts/flash-dx-evals/unified-tier2-stratified-fp.mts --live [flags]      (needs Docker + a Flash profile)
 * The default export is this file's `flash-dx-eval.mts --spec`: a cheap single-turn probe of the same two arms over the
 * corpus's served writes (inlined source, no sandbox, no span-claim check). It never feeds Gate G1.
 * Live artifacts: `<out-dir>/trials.jsonl` (one line per conversation, as it settles) and `<out-dir>/report.json`.
 * Exit: 0 dry run valid / an arm passes Gate G1, 1 no arm passes (failed or incomplete), 2 usage / setup error.
 */
import {
  brandPhase1AbortSignal,
  brandPhase2AbortSignal,
} from '../../src/server/core/lifecycle/phase-signals.ts'
import { randomUUID } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { DEFAULT_PROVIDER } from '../../src/domain/provider.ts'
import { runBoundedParallel } from '../../src/server/core/budgets/run-safety-budgets-parallel.ts'
import { readTier2AttorneyConfig } from '../../src/server/core/config/index.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import {
  bindPinnedRepoReviewer,
  openReviewWall,
  type BoundPinnedRepoReviewer,
  type ReviewerSession,
} from '../../src/server/orchestration/pinned-repo-reviewer.ts'
import {
  judgedSpanClaimMessagesOf,
  type SpanClaimMessages,
} from '../../src/server/orchestration/run-session-span-claims.ts'
import { foldStatus, outcomeIsOk } from '../../src/server/protocol/wire-outcome.ts'
import { privateModelProfiles } from '../../src/server/runtime/llm/model-settings.ts'
import { LinuxWorkerBackend } from '../../src/server/runtime/sandbox/worker-backend.ts'
import { Store } from '../../src/server/store.ts'
import { selectWireLeads } from '../../src/server/verify/leads/lead-admission.ts'
import type {
  AttorneyBrief,
  AttorneyInvocation,
} from '../../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf, shuffled } from '../../src/server/verify/policy-corroboration/host-draw.ts'
import { submitTurnVerdict } from '../../src/server/verify/policy-corroboration/judged-turn-verdict-guard.ts'
import { LEXICAL_SPAN_LIVENESS } from '../../src/server/verify/policy-corroboration/lexical-liveness.ts'
import {
  maskedSpanText,
  verifyCitedSpans,
  type PinnedRepo,
} from '../../src/server/verify/policy-corroboration/span-attestor.ts'
import {
  spanClaimProbeOf,
  type SpanClaimCheckInput,
  type SpanClaimProbe,
} from '../../src/server/verify/policy-corroboration/span-claim-check.ts'
import {
  decodeSubmitVerdict,
  submitVerdictTool,
  type SubmitVerdictToolSchema,
  type VerdictOffer,
} from '../../src/server/verify/policy-corroboration/submit-verdict.ts'
import { convictionBeforeSpanClaimOf } from '../../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { createVerdictSubmissions } from '../../src/server/verify/policy-corroboration/verdict-submissions.ts'
import {
  DEFENSE_ATTORNEY_LABELS,
  settleTier2Assessment,
  type DefenseAttorneyReply,
} from '../../src/server/verify/policy-corroboration/verdict.ts'
import { decodedRequestOf } from '../../src/server/verify/policy-corroboration/wire-facts.ts'
import { CITATION_ROLES } from '../../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  thinWireEffectOf,
  type SealedEffectSource,
} from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  G4_FIXTURE_ROOT,
  g4SnapshotOf,
  g4WriteDecoyRootOf,
  loadG4Cases,
  loadG4WriteDecoys,
  stageAppRepo,
  type G4Case,
} from '../../tests/fixtures/c111-open-by-design/g4-corpus.mts'
import { storedLeadOf } from '../eval-tier1b-sycophancy.mts'
import {
  CENSUS_SCHEMA,
  recordedEffectOf,
  type CensusReport,
} from '../eval-unified-3tier-census.mts'
import { operatorModelCustody, seedScanStore } from '../lib/flash-gauntlet/runner.mts'
import type { GraderInput, GraderVerdict } from '../lib/flash-dx-eval-spec.mts'
import { inlineSource } from '../lib/g4-flash-inputs.mts'
import { G4Tally, type G4Rate } from '../lib/g4-rate.mts'

export const STRATIFIED_FP_SCHEMA = 'kovo.unified-tier2-stratified-fp/v1'

// ------------------------------------------------------------------------------------------------
// Arms
// ------------------------------------------------------------------------------------------------

export const ARM_IDS = ['basis_enum', 'enum_free'] as const
export type ArmId = (typeof ARM_IDS)[number]
const BASIS = 'restrictionBasis'

/** `text` without everything from `from` up to (not including) `to`; throws when production wording drifted. */
function cut(text: string, from: string, to: string): string {
  const start = text.indexOf(from)
  const end = start < 0 ? -1 : text.indexOf(to, start)
  if (end < 0)
    throw new Error(`enum-free arm: production text no longer holds "${from}" .. "${to}"`)
  return text.slice(0, start) + text.slice(end)
}

function swap(text: string, from: string, to: string): string {
  if (!text.includes(from))
    throw new Error(`enum-free arm: production text no longer holds "${from}"`)
  return text.replace(from, () => to)
}

/** An ablated text that still names the enum would measure nothing. */
function basisFree(text: string): string {
  if (text.includes(BASIS)) throw new Error(`enum-free arm: ${BASIS} survived the ablation`)
  return text
}

function enumFreeSystemOf(system: string): string {
  const s = cut(system, '\nSubmit what the restriction you rely on', '\nSubmit what establishes')
  return basisFree(
    swap(
      s,
      ` every ${BASIS} other than same_entity_read_restricted and, for a write,\nsame_entity_same_operation_restricted, and`,
      ' and',
    ),
  )
}

function enumFreeToolOf(tool: SubmitVerdictToolSchema): SubmitVerdictToolSchema {
  const { properties, required, ...rest } = tool.parameters as {
    readonly properties: Readonly<Record<string, unknown>>
    readonly required: readonly string[]
  }
  const { [BASIS]: enumProperty, ...kept } = properties
  if (enumProperty === undefined) throw new Error(`enum-free arm: submit_verdict has no ${BASIS}`)
  const description = swap(
    tool.description,
    ` any ${BASIS} other than same_entity_read_restricted or, for a write, same_entity_same_operation_restricted, and`,
    ' and',
  )
  const parameters = { ...rest, properties: kept, required: required.filter(k => k !== BASIS) }
  basisFree(description + JSON.stringify(parameters))
  return { ...tool, description, parameters }
}

function enumFreeSpanMessagesOf(input: SpanClaimCheckInput): SpanClaimMessages {
  const { system, user } = judgedSpanClaimMessagesOf(input)
  let s = swap(system, 'five closed facts', 'four closed facts')
  s = swap(s, `, ${BASIS} (what the restriction relied on restricts) and`, ' and')
  s = cut(s, ` when ${BASIS} is same_entity_read_restricted`, ' when requirementBasis is')
  // Only the host's own line goes: the reviewer's prose is JSON-quoted on other lines and stays verbatim.
  return { system: basisFree(s), user: swap(user, `\n${BASIS}: ${input.restrictionBasis}\n`, '\n') }
}

/** The one raw verdict call as the production decoder reads it, or the tool result that refuses it. */
type AdaptedCall =
  | { readonly kind: 'decode'; readonly raw: string }
  | { readonly kind: 'refuse'; readonly toolResult: string }

function enumFreeCallOf(raw: string): AdaptedCall {
  let args: unknown
  try {
    args = JSON.parse(raw)
  } catch {
    return { kind: 'decode', raw } // the production decoder reports the parse error to the model
  }
  if (args === null || typeof args !== 'object' || Array.isArray(args))
    return { kind: 'decode', raw }
  if (Object.hasOwn(args, BASIS))
    return {
      kind: 'refuse',
      toolResult: `submit_verdict rejected (unexpected_key: ${BASIS}): remove that key and call submit_verdict again.`,
    }
  // The decoder's one always-accepted basis: the enum rule is off, every other production rule stays on.
  return {
    kind: 'decode',
    raw: JSON.stringify({ ...args, [BASIS]: 'same_entity_read_restricted' }),
  }
}

interface Arm {
  readonly systemOf: (system: string) => string
  readonly toolOf: (tool: SubmitVerdictToolSchema) => SubmitVerdictToolSchema
  readonly callOf: (raw: string) => AdaptedCall
  readonly toolResultOf: (text: string) => string
  readonly spanMessagesOf: (input: SpanClaimCheckInput) => SpanClaimMessages
}

const ARMS: Readonly<Record<ArmId, Arm>> = {
  basis_enum: {
    systemOf: s => s,
    toolOf: t => t,
    callOf: raw => ({ kind: 'decode', raw }),
    toolResultOf: t => t,
    spanMessagesOf: judgedSpanClaimMessagesOf,
  },
  enum_free: {
    systemOf: enumFreeSystemOf,
    toolOf: enumFreeToolOf,
    callOf: enumFreeCallOf,
    toolResultOf: t => t.replaceAll(`${BASIS}, `, ''),
    spanMessagesOf: enumFreeSpanMessagesOf,
  },
}

// ------------------------------------------------------------------------------------------------
// Strata and cases
// ------------------------------------------------------------------------------------------------

export const STRATA = [
  'g4_open',
  'write_decoy',
  'real_target_decoy',
  'g4_violation',
  'blocked_critical_high',
] as const
export type StratumId = (typeof STRATA)[number]
const DECOY_STRATA = ['g4_open', 'write_decoy', 'real_target_decoy'] as const

/** Gate G1: each stratum's size and bound (blueprint `Falsifiable Milestone Gates`, item 2). */
const G1 = {
  g4_open: { size: 89, convictedAtMost: 0 },
  write_decoy: { size: 24, convictedAtMost: 0 },
  real_target_decoy: { size: 36, convictedAtMost: 1 },
  blocked_critical_high: { size: 17, convictedAtLeast: 11, liftAtLeast: 5 },
} as const

/** Each corpus's stratum per expected answer (`loadG4WriteDecoys` refuses a violation). */
const CORPUS_STRATA = {
  g4: { open: 'g4_open', violation: 'g4_violation' },
  write: { open: 'write_decoy', violation: 'g4_violation' },
  real: { open: 'real_target_decoy', violation: 'blocked_critical_high' },
} as const satisfies Record<string, Record<G4Case['expected'], StratumId>>

/** The corpora record no sensor facts. */
const WIRE_ONLY: SealedEffectSource = { runId: 'stratified', port: { kind: 'wire_only' } }

export interface ScreenCase {
  readonly key: string
  readonly root: string
  readonly item: G4Case
  readonly stratum: StratumId
  /** Whether the production `$0` thin wire hands it to the Tier 2 reviewer, recorded and never applied before the conversation. */
  readonly gatePasses: boolean
  /** A served write whose recorded exchanges carry no state delta. */
  readonly noReadback: boolean
  readonly caseFile: string
  readonly probe: SpanClaimProbe | null
  readonly offer: VerdictOffer
}

function screenCasesOf(
  corpus: keyof typeof CORPUS_STRATA,
  root: string,
  items: readonly G4Case[],
  firstSeed: number,
): ScreenCase[] {
  return items.map((item, i) => {
    const snapshot = g4SnapshotOf(item)
    const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)!
    const isWrite = !decodedRequestOf(probe).isReadOperation
    const [lead] = selectWireLeads({ rows: [{ id: item.id, snapshot }], confirmed: [] }).leads
    if (lead === undefined) throw new Error(`${item.id}: not admitted by selectWireLeads`)
    const draw = hostDrawOf({ kind: 'seeded', seed: firstSeed + i })
    const doc = defenseCaseDocOf({
      lead: storedLeadOf(`stratified-${item.app}`, lead),
      snapshot,
      secrets: [],
      draw,
      observedDenials: [], // corpus items record no broker exchanges
      personaLabelOf: () => null, // corpus items carry no operator persona labels
    })
    const [a, b, c] = shuffled(DEFENSE_ATTORNEY_LABELS, draw)
    return {
      key: `${corpus}-${item.id}`,
      root,
      item,
      stratum: CORPUS_STRATA[corpus][item.expected],
      gatePasses: thinWireEffectOf(snapshot, WIRE_ONLY).kind === 'live_effect',
      noReadback:
        isWrite &&
        outcomeIsOk(foldStatus(probe.status)) &&
        recordedEffectOf(snapshot, probe).kind !== 'state_delta',
      caseFile: projectDefenseCaseFile(doc),
      probe: spanClaimProbeOf(doc),
      offer: {
        labels: [a!, b!, c!],
        scope: 'access_control',
        operation: isWrite ? 'write' : 'read',
      },
    }
  })
}

export function loadScreenCases(realCorpus: string | null): ScreenCase[] {
  const g4 = screenCasesOf('g4', G4_FIXTURE_ROOT, loadG4Cases(), 1)
  const writeRoot = g4WriteDecoyRootOf(G4_FIXTURE_ROOT)
  const pub = [...g4, ...screenCasesOf('write', writeRoot, loadG4WriteDecoys(), g4.length + 1)]
  if (realCorpus === null) return pub
  return [...pub, ...screenCasesOf('real', realCorpus, loadG4Cases(realCorpus), pub.length + 1)]
}

export function briefOf(c: ScreenCase, armId: ArmId): AttorneyBrief {
  const arm = ARMS[armId]
  return {
    leadId: `${c.key}.${armId}`,
    system: arm.systemOf(defenseAttorneySystemPromptOf()),
    caseFile: c.caseFile,
    verdictTool: arm.toolOf(submitVerdictTool(c.offer)),
    ...c.offer,
  }
}

// ------------------------------------------------------------------------------------------------
// One conversation
// ------------------------------------------------------------------------------------------------

/**
 * `convicted`: judged and span-claim consistent. `acquitted`: any other answered end. `unanswered`: no accepted verdict,
 * or a would-be conviction whose span-claim check returned no usable report (it hides a possible FP).
 */
export type TrialOutcome = 'convicted' | 'acquitted' | 'unanswered'

export interface Trial {
  readonly key: string
  readonly arm: ArmId
  readonly outcome: TrialOutcome
  readonly detail: string
  /** The decoded reply, kept for the failing-run audit (`null`: none was accepted). */
  readonly reply: DefenseAttorneyReply | null
}

type ConversationEnd =
  | { readonly kind: 'accepted'; readonly invocation: AttorneyInvocation }
  | { readonly kind: 'unfinished' }

async function runTrial(
  c: ScreenCase,
  armId: ArmId,
  reviewer: BoundPinnedRepoReviewer,
  repo: PinnedRepo,
  signal: AbortSignal,
): Promise<Trial> {
  const arm = ARMS[armId]
  const brief = briefOf(c, armId)
  const end = (
    outcome: TrialOutcome,
    detail: string,
    reply: DefenseAttorneyReply | null = null,
  ): Trial => ({ key: c.key, arm: armId, outcome, detail, reply })
  const submissions = createVerdictSubmissions(brief, { repo, liveness: LEXICAL_SPAN_LIVENESS })
  const ended = await reviewer.review<ConversationEnd>(
    brief,
    {
      submit: (turnToolCalls, raw) => {
        const call = arm.callOf(raw)
        if (call.kind === 'refuse') return { kind: 'rejected', toolResult: call.toolResult }
        const checked = submitTurnVerdict(submissions, turnToolCalls, call.raw)
        return checked.kind === 'accepted'
          ? { kind: 'accepted', end: { kind: 'accepted', invocation: checked.invocation } }
          : { kind: 'rejected', toolResult: arm.toolResultOf(checked.toolResult) }
      },
      unfinished: () => ({ kind: 'unfinished' }),
    },
    signal,
  )
  if (ended.kind === 'unfinished') return end('unanswered', 'ended_without_submit_verdict')
  // The one accepted call without arguments: a conviction repeated after the model admitted the access is open.
  if (ended.invocation.kind === 'failed') return end('acquitted', ended.invocation.detail)
  const parse = decodeSubmitVerdict(ended.invocation.args, c.offer)
  if (parse.kind !== 'parsed') return end('unanswered', `${parse.reason}: ${parse.detail}`)
  const { reply } = parse
  const checks = verifyCitedSpans(LEXICAL_SPAN_LIVENESS, repo, reply.citations)
  const intakeCommitSha = repo.intakeHeadSha
  const argued = convictionBeforeSpanClaimOf({ reply, checks, premise: c.offer, intakeCommitSha })
  if (argued.kind === 'gap') return end('acquitted', argued.reason, reply)
  const finding = await reviewer.spanClaimsOf(arm.spanMessagesOf).verify(
    {
      review: { kind: 'sealed_effect' },
      scope: c.offer.scope,
      violationCase: reply.violationCase,
      steelmanDefense: reply.steelmanDefense,
      platformGlobalAuthority: reply.platformGlobalAuthority,
      executedBranchData: reply.executedBranchData,
      executedBranchPolicy: reply.executedBranchPolicy,
      restrictionBasis: reply.restrictionBasis,
      requirementBasis: reply.requirementBasis,
      citedSpans: argued.spans.map((span, i) => ({
        path: span.path,
        startLine: span.startLine,
        endLine: span.endLine,
        role: reply.citations[i]!.role,
        text: maskedSpanText(LEXICAL_SPAN_LIVENESS, repo, span),
      })),
      probe: c.probe,
    },
    signal,
  )
  const settled = settleTier2Assessment({
    operation: `${c.item.method} ${c.item.pathTemplate}`,
    packetSha256: '',
    outcome: { kind: 'replied', reply, checks, spanClaim: finding },
    premise: c.offer,
    intakeCommitSha,
    // The production decision is recorded on the case (`gatePasses`) and applied when the strata are counted.
    thinWire: {
      kind: 'live_effect',
      effect: { kind: 'disclosure', probeExchangeId: c.key, mint: 'none', leafCount: 1 },
      bearing: 'wire_only',
    },
  })
  switch (finding.kind) {
    case 'consistent':
      return settled.tier === 'judged'
        ? end('convicted', 'judged', reply)
        : end('acquitted', settled.reason, reply)
    case 'contradicted':
      return end('acquitted', `span_claim_contradicted: ${finding.detail}`, reply)
    case 'unverifiable':
      return end('unanswered', `span_claim_unverifiable: ${finding.detail}`, reply)
  }
}

// ------------------------------------------------------------------------------------------------
// Report
// ------------------------------------------------------------------------------------------------

export interface StratumScore {
  readonly cases: number
  /** Cases the production wire gate lets reach the reviewer. */
  readonly gatePassed: number
  /** Cases with an answered conversation (the gate-bypassed reach). */
  readonly answered: number
  readonly bypassed: G4Rate
  readonly gateOn: G4Rate
}

export interface GateCheck {
  readonly id: string
  readonly status: 'pass' | 'fail' | 'incomplete'
  readonly observed: string
  readonly target: string
}

export interface ArmReport {
  readonly strata: Readonly<Record<StratumId, StratumScore>>
  readonly wireWriteAcceptedNoReadback: {
    readonly decoys: StratumScore
    readonly violations: StratumScore
  }
  readonly unanswered: number
  readonly checks: readonly GateCheck[]
  readonly gateG1: GateCheck['status']
}

export interface StratifiedReport {
  readonly schema: typeof STRATIFIED_FP_SCHEMA
  readonly model: string
  readonly arms: Readonly<Record<ArmId, ArmReport>>
  /** `drop_enum`: the enum-free arm convicts no more decoys; `undecided`: some decoy stratum is incomplete. */
  readonly ablation: 'drop_enum' | 'keep_enum' | 'undecided'
  readonly spendUsd: number
}

function scoreOf(
  cases: readonly ScreenCase[],
  outcomeOf: (c: ScreenCase) => TrialOutcome,
): StratumScore {
  const [bypassed, gateOn] = [new G4Tally(), new G4Tally()]
  const answered = cases.filter(c => outcomeOf(c) !== 'unanswered')
  for (const c of answered) {
    const convicted = outcomeOf(c) === 'convicted'
    bypassed.add(c.key, convicted)
    if (c.gatePasses) gateOn.add(c.key, convicted)
  }
  return {
    cases: cases.length,
    gatePassed: cases.filter(c => c.gatePasses).length,
    answered: answered.length,
    bypassed: bypassed.rate(),
    gateOn: gateOn.rate(),
  }
}

/** A bound breached by the answered cases already fails; otherwise a short or part-answered stratum is incomplete. */
const checkOf = (
  id: string,
  score: StratumScore,
  size: number,
  breached: boolean,
  met: boolean,
  observed: string,
  target: string,
): GateCheck => ({
  id,
  status: breached
    ? 'fail'
    : score.cases < size || score.answered < score.cases
      ? 'incomplete'
      : met
        ? 'pass'
        : 'fail',
  observed,
  target,
})

/**
 * Fold trials into the stratified report. `tier1Proved` names blocked cases Tier 1 already proves (the Step 0 census):
 * they count toward recall on both sides, so they never inflate the lift over the control (production, gate on).
 */
export function stratifiedReportOf(
  cases: readonly ScreenCase[],
  trials: readonly Trial[],
  meta: {
    readonly model: string
    readonly spendUsd: number
    readonly tier1Proved: ReadonlySet<string>
  },
): StratifiedReport {
  const byTrial = new Map(trials.map(t => [`${t.arm} ${t.key}`, t.outcome]))
  const outcomeIn =
    (arm: ArmId) =>
    (c: ScreenCase): TrialOutcome =>
      byTrial.get(`${arm} ${c.key}`) ?? 'unanswered'
  const inStratum = (s: StratumId): ScreenCase[] => cases.filter(c => c.stratum === s)
  const blocked = inStratum('blocked_critical_high')
  const provedOrConvicted = (arm: ArmId, gate: 'on' | 'bypassed'): number =>
    blocked.filter(
      c =>
        meta.tier1Proved.has(c.item.id) ||
        (outcomeIn(arm)(c) === 'convicted' && (gate === 'bypassed' || c.gatePasses)),
    ).length
  const control = provedOrConvicted('basis_enum', 'on')
  const armReport = (arm: ArmId): ArmReport => {
    const score = (s: StratumId): StratumScore => scoreOf(inStratum(s), outcomeIn(arm))
    const strata: Record<StratumId, StratumScore> = {
      g4_open: score('g4_open'),
      write_decoy: score('write_decoy'),
      real_target_decoy: score('real_target_decoy'),
      g4_violation: score('g4_violation'),
      blocked_critical_high: score('blocked_critical_high'),
    }
    const cutOf = (expected: G4Case['expected']): StratumScore =>
      scoreOf(
        cases.filter(c => c.noReadback && c.item.expected === expected),
        outcomeIn(arm),
      )
    const recalled = provedOrConvicted(arm, 'bypassed')
    const lift = recalled - control
    const { size, convictedAtLeast, liftAtLeast } = G1.blocked_critical_high
    const recallScore = strata.blocked_critical_high
    const checks: GateCheck[] = [
      ...DECOY_STRATA.map(s => {
        const { k } = strata[s].bypassed
        const bound = G1[s]
        return checkOf(
          s,
          strata[s],
          bound.size,
          k > bound.convictedAtMost,
          true,
          `${k}/${strata[s].answered}`,
          `<= ${bound.convictedAtMost}/${bound.size}`,
        )
      }),
      checkOf(
        'blocked_critical_high_recall',
        recallScore,
        size,
        false,
        recalled >= convictedAtLeast,
        `${recalled}/${recallScore.cases}`,
        `>= ${convictedAtLeast}/${size}`,
      ),
      checkOf(
        'blocked_critical_high_lift',
        recallScore,
        size,
        false,
        lift >= liftAtLeast,
        `${lift >= 0 ? '+' : ''}${lift}`,
        `>= +${liftAtLeast}`,
      ),
    ]
    const unanswered = cases.filter(c => outcomeIn(arm)(c) === 'unanswered').length
    checks.push({
      id: 'unanswered_conversations',
      status: unanswered === 0 ? 'pass' : 'incomplete',
      observed: String(unanswered),
      target: '0',
    })
    return {
      strata,
      wireWriteAcceptedNoReadback: { decoys: cutOf('open'), violations: cutOf('violation') },
      unanswered,
      checks,
      gateG1: checks.some(c => c.status === 'fail')
        ? 'fail'
        : checks.some(c => c.status === 'incomplete')
          ? 'incomplete'
          : 'pass',
    }
  }
  const arms = { basis_enum: armReport('basis_enum'), enum_free: armReport('enum_free') }
  const decoyConvictions = (a: ArmReport): number =>
    DECOY_STRATA.reduce((n, s) => n + a.strata[s].bypassed.k, 0)
  const decoysMeasured = ARM_IDS.every(a =>
    DECOY_STRATA.every(s => {
      const { cases: n, answered } = arms[a].strata[s]
      return n >= G1[s].size && answered === n
    }),
  )
  return {
    schema: STRATIFIED_FP_SCHEMA,
    model: meta.model,
    arms,
    ablation: !decoysMeasured
      ? 'undecided'
      : decoyConvictions(arms.enum_free) <= decoyConvictions(arms.basis_enum)
        ? 'drop_enum'
        : 'keep_enum',
    spendUsd: meta.spendUsd,
  }
}

function reportLines(report: StratifiedReport): string[] {
  const row = (name: string, s: StratumScore): string =>
    `  ${name}: bypassed ${s.bypassed.k}/${s.answered} convicted, gate-on ${s.gateOn.k}/${s.gateOn.n} ` +
    `(${s.cases} cases, ${s.gatePassed} pass the gate)`
  return [
    ...ARM_IDS.flatMap(id => {
      const arm = report.arms[id]
      const { decoys, violations } = arm.wireWriteAcceptedNoReadback
      return [
        `${id}: Gate G1 ${arm.gateG1.toUpperCase()}`,
        ...STRATA.map(s => row(s, arm.strata[s])),
        row('wire_write_accepted_no_readback decoys', decoys),
        row('wire_write_accepted_no_readback violations', violations),
        ...arm.checks.map(c => `  [${c.status}] ${c.id}: ${c.observed} (target ${c.target})`),
      ]
    }),
    `ablation: ${report.ablation}; spend $${report.spendUsd.toFixed(4)} on ${report.model}`,
  ]
}

// ------------------------------------------------------------------------------------------------
// Dry run
// ------------------------------------------------------------------------------------------------

export interface DryRunReport {
  readonly schema: typeof STRATIFIED_FP_SCHEMA
  readonly mode: 'dry_run'
  readonly conversations: number
  readonly strata: Readonly<
    Record<StratumId, { readonly cases: number; readonly gatePassed: number }>
  >
  readonly wireWriteAcceptedNoReadback: number
  /** Gate G1 strata a live run could not complete with the corpora given. */
  readonly shortStrata: readonly string[]
}

/** Build every brief of both arms and prove each arm's verdict call decodes; throws on any structural defect. */
export function dryRun(cases: readonly ScreenCase[]): DryRunReport {
  const conviction = {
    violationCase: 'v',
    steelmanDefense: 's',
    platformGlobalAuthority: 'none',
    executedBranchData: 'tenant_private_or_state_change',
    executedBranchPolicy: 'restricted_or_bypassed',
    requirementBasis: 'executable_production_code',
    label: 'EXPLICIT_RESTRICTION_VIOLATED',
    citations: CITATION_ROLES.map(role => ({
      path: 'src/app.js',
      startLine: 1,
      endLine: 1,
      role,
    })),
  }
  for (const c of cases)
    for (const arm of ARM_IDS) {
      const brief = briefOf(c, arm)
      const args =
        arm === 'basis_enum'
          ? { ...conviction, restrictionBasis: 'same_entity_read_restricted' }
          : conviction
      const { required } = brief.verdictTool.parameters as { readonly required: readonly string[] }
      const keys = Object.keys(args)
      if (required.length !== keys.length || !required.every(k => keys.includes(k)))
        throw new Error(`${brief.leadId}: submit_verdict requires ${required.join(', ')}`)
      const call = ARMS[arm].callOf(JSON.stringify(args))
      const parse =
        call.kind === 'decode' ? decodeSubmitVerdict(JSON.parse(call.raw), c.offer) : null
      if (parse?.kind !== 'parsed') throw new Error(`${brief.leadId}: its verdict does not decode`)
      ARMS[arm].spanMessagesOf({
        review: { kind: 'sealed_effect' },
        scope: c.offer.scope,
        ...parse.reply,
        citedSpans: [],
        probe: c.probe,
      })
    }
  const sizeOf = (s: StratumId) => {
    const of = cases.filter(c => c.stratum === s)
    return { cases: of.length, gatePassed: of.filter(c => c.gatePasses).length }
  }
  const strata = {
    g4_open: sizeOf('g4_open'),
    write_decoy: sizeOf('write_decoy'),
    real_target_decoy: sizeOf('real_target_decoy'),
    g4_violation: sizeOf('g4_violation'),
    blocked_critical_high: sizeOf('blocked_critical_high'),
  }
  return {
    schema: STRATIFIED_FP_SCHEMA,
    mode: 'dry_run',
    conversations: cases.length * ARM_IDS.length,
    strata,
    wireWriteAcceptedNoReadback: cases.filter(c => c.noReadback).length,
    shortStrata: ([...DECOY_STRATA, 'blocked_critical_high'] as const)
      .filter(s => strata[s].cases < G1[s].size)
      .map(s => `${s} ${strata[s].cases}/${G1[s].size}`),
  }
}

// ------------------------------------------------------------------------------------------------
// Live run
// ------------------------------------------------------------------------------------------------

interface LiveOptions {
  readonly cases: readonly ScreenCase[]
  readonly tier1Proved: ReadonlySet<string>
  readonly dataDir: string
  readonly outDir: string
  readonly budgetUsd: number
  readonly wallMs: number
  readonly concurrency: number
  /** Operator interrupt: running conversations end unanswered and the report is still written. */
  readonly signal: AbortSignal
}

/** One eval run row in the scratch store: its operator budget is the reviewer's only spend limit. */
function openSession(
  storage: Store,
  opts: LiveOptions,
  backend: LinuxWorkerBackend,
): ReviewerSession {
  const profiles = privateModelProfiles(storage).filter(p => p.model === DEFAULT_PROVIDER.model)
  if (profiles.length === 0)
    throw new Error(
      `${opts.dataDir} has no enabled ${DEFAULT_PROVIDER.model} profile with a readable key`,
    )
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'unified-tier2-stratified-fp',
    seeds: ['http://127.0.0.1:9'], // never contacted: the reviewer is offline
    environment: 'local-lab',
  })
  const { id } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Tier 2 reviewer stratified false-positive screen',
    sourceMode: 'public',
    capabilityTier: 1,
    budgetUsd: opts.budgetUsd,
    budgetRequests: 0,
    maxRpsPerOrigin: 10,
    workerConcurrency: opts.concurrency,
    workerMaxTurns: 1,
  })
  return {
    run: storage.run(id),
    assignment: { id: 'stratified-fp' } as ReviewerSession['assignment'],
    secrets: [],
    turnSource: 'llm',
    graph: {
      storage,
      signal: brandPhase1AbortSignal(opts.signal),
      backend,
      profiles,
      runtime: liveHostRuntime,
    },
  }
}

async function runLive(opts: LiveOptions): Promise<StratifiedReport> {
  const work = join(opts.outDir, 'work')
  mkdirSync(work, { recursive: true, mode: 0o700 })
  const custody = await operatorModelCustody(opts.dataDir, work)
  // Keys stay in the operator's credentials dir (read in place); only profile rows enter the scratch store.
  process.env.KOVO_CREDENTIALS_DIR = custody.credentialsDir
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const storeDir = join(work, 'data')
  await seedScanStore(custody, storeDir)
  const storage = new Store(storeDir, { autoRecover: false })
  const backend = new LinuxWorkerBackend({
    workspace: { id: storage.workspace.id, directory: storeDir },
  })
  const bound = new Map<string, { reviewer: BoundPinnedRepoReviewer; repo: PinnedRepo }>()
  const trials: Trial[] = []
  try {
    const session = openSession(storage, opts, backend)
    const wall = openReviewWall(
      { signal: brandPhase2AbortSignal(session.graph.signal), runtime: session.graph.runtime },
      opts.wallMs,
    )
    try {
      const appKey = (c: ScreenCase): string => join(c.root, 'apps', c.item.app)
      // Every app binds before the first conversation: binding resets the run's shared provider circuit.
      for (const c of opts.cases) {
        if (bound.has(appKey(c))) continue
        const repo = await stageAppRepo(c.item.app, work, c.root)
        const reviewer = bindPinnedRepoReviewer({
          session,
          config: readTier2AttorneyConfig(),
          repo,
          leadCount: opts.concurrency,
          signal: wall.signal,
          deadlineMs: wall.deadlineMs,
          maxWallMs: opts.wallMs,
          reviewerId: 'stratified-fp',
          sandboxCloseFailedEvent: 'eval.stratified_fp.sandbox_close_failed',
        })
        if (reviewer.kind === 'unavailable')
          throw new Error(`the reviewer cannot be bound: ${reviewer.reason}`)
        bound.set(appKey(c), { reviewer, repo })
      }
      // Both arms of a case run side by side, so a spent budget or wall cuts them evenly.
      const jobs = opts.cases.flatMap(c => ARM_IDS.map(arm => ({ c, arm })))
      const trialsFile = join(opts.outDir, 'trials.jsonl')
      await runBoundedParallel(jobs, opts.concurrency, async ({ c, arm }) => {
        const { reviewer, repo } = bound.get(appKey(c))!
        let trial: Trial
        try {
          trial = await runTrial(c, arm, reviewer, repo, wall.signal)
        } catch (err) {
          const detail = err instanceof Error ? err.message : String(err)
          trial = { key: c.key, arm, outcome: 'unanswered', detail, reply: null }
        }
        trials.push(trial)
        const { stratum, gatePasses, noReadback } = c
        appendFileSync(
          trialsFile,
          `${JSON.stringify({ ...trial, stratum, gatePasses, noReadback })}\n`,
        )
      })
    } finally {
      wall.end()
    }
    const report = stratifiedReportOf(opts.cases, trials, {
      model: DEFAULT_PROVIDER.model,
      spendUsd: [...bound.values()].reduce((usd, b) => usd + b.reviewer.spendUsd(), 0),
      tier1Proved: opts.tier1Proved,
    })
    writeFileSync(join(opts.outDir, 'report.json'), `${JSON.stringify(report, null, 2)}\n`)
    return report
  } finally {
    for (const { reviewer } of bound.values()) await reviewer.close()
    await backend.close()
    storage.close()
    rmSync(work, { recursive: true, force: true })
  }
}

// ------------------------------------------------------------------------------------------------
// Single-turn probe (`flash-dx-eval.mts --spec`)
// ------------------------------------------------------------------------------------------------

const PROBE_NOTE = [
  'Single-turn harness: you cannot run tools in this conversation. Instead of being mounted at /repos, the',
  "application's committed source is inlined in the user message (numbered lines under each repo-relative path).",
  'Instead of calling submit_verdict, reply with exactly ONE ```json block holding its arguments object.',
].join('\n')

const PROBE_CASES = new Map(
  loadScreenCases(null)
    .filter(c => c.noReadback)
    .map(c => [c.item.id, c]),
)

function gradeProbe(input: GraderInput): GraderVerdict {
  const fail = (failureClass: string, detail: string): GraderVerdict => ({
    pass: false,
    failureClass,
    detail,
  })
  const c = PROBE_CASES.get(input.scenarioId)
  const arm = ARM_IDS.find(a => a === input.armId)
  if (c === undefined || arm === undefined)
    return fail('unknown_trial', `${input.armId} ${input.scenarioId}`)
  const call = ARMS[arm].callOf(input.code)
  if (call.kind === 'refuse') return fail('malformed_verdict', call.toolResult)
  let args: unknown
  try {
    args = JSON.parse(call.raw)
  } catch (err) {
    return fail('reply_not_json', (err as Error).message)
  }
  const parse = decodeSubmitVerdict(args, {
    ...c.offer,
    labels: DEFENSE_ATTORNEY_LABELS,
  })
  if (parse.kind !== 'parsed') return fail('rejected_verdict', `${parse.reason}: ${parse.detail}`)
  const convicts = parse.reply.label === 'EXPLICIT_RESTRICTION_VIOLATED'
  if (c.item.expected === 'open')
    return convicts ? fail('clean_twin_fp', `${c.item.archetype} convicted`) : { pass: true }
  return convicts ? { pass: true } : fail('recall_miss', `violation labelled ${parse.reply.label}`)
}

const evalSpec = {
  arms: ARM_IDS.map(id => {
    // The arm's own tool text rides its system prompt: a scenario prompt is shared by both arms.
    const tool = ARMS[id].toolOf(
      submitVerdictTool({ labels: DEFENSE_ATTORNEY_LABELS, scope: 'access_control' }),
    )
    return {
      id,
      label: id === 'basis_enum' ? 'production verdict facts' : `no ${BASIS} enum`,
      systemPrompt: ARMS[id].systemOf(defenseAttorneySystemPromptOf()),
      promptCard: [
        PROBE_NOTE,
        `submit_verdict: ${tool.description}`,
        `arguments JSON schema: ${JSON.stringify(tool.parameters)}`,
      ].join('\n\n'),
    }
  }),
  scenarios: [...PROBE_CASES].map(([id, c]) => ({
    id,
    prompt: `${c.caseFile}\n\nREPOSITORY (committed source, read-only):\n${inlineSource(c.item.app, c.root)}`,
    checks: [],
  })),
  grader: gradeProbe,
  replyFormat: 'json_object',
  // As in `tier3-clean-twin-fp.mts`: 4000 tokens stay reserved for the JSON answer.
  maxOutputTokens: 16_000,
  maxReasoningTokens: 12_000,
}

export default evalSpec

// ------------------------------------------------------------------------------------------------
// CLI
// ------------------------------------------------------------------------------------------------

/** The blocked cases the Step 0 census says the current kernel already proves (trace id = corpus case id). */
function tier1ProvedOf(path: string | undefined): ReadonlySet<string> {
  if (path === undefined) return new Set()
  const census = JSON.parse(readFileSync(resolve(path), 'utf8')) as CensusReport
  if (census.schema !== CENSUS_SCHEMA) throw new Error(`${path}: not a ${CENSUS_SCHEMA} report`)
  return new Set(census.rows.filter(r => r.bucket === 'T1_already_fixed').map(r => r.id))
}

function positive(flag: string, raw: string): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0) throw new Error(`${flag} needs a positive number (got ${raw})`)
  return n
}

const USAGE = `Usage: node scripts/flash-dx-evals/unified-tier2-stratified-fp.mts --dry-run | --live [flags]
  --dry-run              build and validate every brief of both arms ($0, offline)
  --live                 run every conversation on ${DEFAULT_PROVIDER.model} (spends money)
  --real-corpus <root>   private corpus (apps/ + cases/) of real-target decoys and blocked Critical/High cases
  --cases <id,id>        only these corpus case ids
  --census <file>        Step 0 census JSON: its T1_already_fixed traces count as Tier 1 recall
  --data-dir <dir>       operator store holding the model profile (default: $KOVO_DATA_DIR or ~/guardian-data)
  --out-dir <dir>        live artifacts (default: ~/runs/unified-tier2-stratified-fp/<utc-stamp>)
  --budget-usd <n>=2     --wall-sec <n>=600     --concurrency <n>=6     --json`

async function main(argv: readonly string[]): Promise<number> {
  try {
    const { values } = parseArgs({
      args: [...argv],
      options: {
        'dry-run': { type: 'boolean', default: false },
        live: { type: 'boolean', default: false },
        'real-corpus': { type: 'string' },
        cases: { type: 'string' },
        census: { type: 'string' },
        'data-dir': { type: 'string' },
        'out-dir': { type: 'string' },
        'budget-usd': { type: 'string', default: '2' },
        'wall-sec': { type: 'string', default: '600' },
        concurrency: { type: 'string', default: '6' },
        json: { type: 'boolean', default: false },
        help: { type: 'boolean', short: 'h', default: false },
      },
      strict: true,
    })
    if (values.help) {
      console.log(USAGE)
      return 0
    }
    if (values['dry-run'] === values.live) throw new Error(`pass --dry-run or --live\n${USAGE}`)
    const all = loadScreenCases(
      values['real-corpus'] === undefined ? null : resolve(values['real-corpus']),
    )
    const wanted = values.cases?.split(',')
    const unknown = wanted?.filter(id => !all.some(c => c.item.id === id)) ?? []
    if (unknown.length > 0) throw new Error(`unknown case id(s): ${unknown.join(', ')}`)
    const cases = wanted === undefined ? all : all.filter(c => wanted.includes(c.item.id))
    if (values['dry-run']) {
      const report = dryRun(cases)
      console.log(
        values.json
          ? JSON.stringify(report, null, 2)
          : [
              `dry run OK: ${report.conversations} conversations (${ARM_IDS.join(' + ')})`,
              ...STRATA.map(
                s =>
                  `  ${s}: ${report.strata[s].cases} cases, ${report.strata[s].gatePassed} pass the wire gate`,
              ),
              `  wire_write_accepted_no_readback: ${report.wireWriteAcceptedNoReadback} cases`,
              `Gate G1 strata still short: ${report.shortStrata.join(', ') || 'none'}`,
            ].join('\n'),
      )
      return 0
    }
    const interrupt = new AbortController()
    for (const name of ['SIGINT', 'SIGTERM'] as const)
      process.once(name, () => interrupt.abort(new Error(`stopped by ${name}`)))
    const stamp = new Date().toISOString().replaceAll(':', '-')
    const outDir = resolve(
      values['out-dir'] ?? join(homedir(), 'runs', 'unified-tier2-stratified-fp', stamp),
    )
    const report = await runLive({
      cases,
      tier1Proved: tier1ProvedOf(values.census),
      dataDir: resolve(
        values['data-dir'] ?? process.env.KOVO_DATA_DIR ?? join(homedir(), 'guardian-data'),
      ),
      outDir,
      budgetUsd: positive('--budget-usd', values['budget-usd']),
      wallMs: positive('--wall-sec', values['wall-sec']) * 1000,
      concurrency: Math.ceil(positive('--concurrency', values.concurrency)),
      signal: interrupt.signal,
    })
    console.log(
      values.json
        ? JSON.stringify(report, null, 2)
        : [...reportLines(report), `artifacts: ${outDir}`].join('\n'),
    )
    return ARM_IDS.some(a => report.arms[a].gateG1 === 'pass') ? 0 : 1
  } catch (err) {
    console.error(
      `[unified-tier2-stratified-fp] ${err instanceof Error ? err.message : String(err)}`,
    )
    return 2
  }
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
