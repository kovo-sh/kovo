/**
 * Experiment `coding-swarm-high-coord` engine entry (C38 Wave 1 Challenger #3): a high-reasoning LeadCoordinator
 * (`reasoningEffort: 'high'`) decomposes the target architecture into surgical verification leads and re-plans
 * stuck leads from exact kernel `{ failedStage, reasonCode }` history, while parallel bulk execution workers
 * (`reasoningEffort: 'medium'`) run the briefs through the host broker and the 2-round confirmation kernel.
 * Execution never waits on planning: the decomposition runs in the background and posts each `emit_plan` batch
 * live, while worker waves start at once on host-projected surface leads (wire templates no lead or receipt covers
 * yet); every wave drains the coordinator batches that landed so far first and tops up with projected leads.
 *
 * Works white-box (`rt.repo`) and black-box (`repo: null`); every confirmation is kernel-settled. The run stops on
 * the operator USD budget (`telemetry.spendUsd()`) or `cfg.maxTurns`. BOTH modes first run the shared deterministic
 * floor (`runSwarmDeterministicFloor`: cross-persona GET liveness + one kernel `prove` differential per operation);
 * agentic mode strictly adds to it — the floor's kernel receipts seed the EscalationBoard, so the coordinator never
 * plans (and workers never re-prove) an operation the floor already settled.
 * Registers itself in the quarantined experiment registry on import (same path as `lead-coordinator`); only
 * `scripts/arena-race.ts` and tests import this module (1-way fence). Exports nothing.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  resolveSwarmSessionBriefMaxBytes,
  resolveToolOutputMaxBytes,
} from '../../core/budgets/run-safety-budgets-llm.ts'
import { readFileSync } from 'node:fs'
import { createAdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
  RuntimeWireTemplate,
} from '../../core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../registry.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import {
  FLOOR_DIFFERENTIAL_ORACLE,
  floorSummaryFact,
  isSwarmNonAuthzOracle,
  runSwarmDeterministicFloor,
} from '../../engine/coding-swarm/swarm-floor.ts'
import { coverageFrontierTemplates } from '../../engine/runtime-coverage-binding.ts'
import { callLlm, runEscalationSwarm, stopReason, syncTranscript } from './escalation-swarm.ts'
import type { SwarmContext } from './escalation-swarm.ts'
import { EscalationBoard, LeadPlanner } from './lead-planner.ts'
import { leadFamilyOf, prioritizeSurface, takeFamilyDiverse } from './surface-priority.ts'
import { wireTemplateIdentity } from '../../core/coverage/obligation-priority.ts'
import {
  buildCompactRouteCatalog,
  createRouteTriageCallerFromSwarmLlm,
  describeRouteTriage,
  rankRouteFamiliesWithLlm,
} from '../../core/coverage/llm-route-triage.ts'
import type { HighCoordRuntime } from './lead-planner.ts'

const CODING_SWARM_HIGH_COORD_ID = 'coding-swarm-high-coord'
/**
 * Planner-declared exhaustion: one empty pass may be a fluke, a second consecutive one means nothing uncovered remains.
 * Only counted while the live host surface has no unvisited operation left: an unvisited template is always projected
 * into a lead (and resets the streak) before another planning pass is judged.
 */
const CONSECUTIVE_EMPTY_PLANS_TO_STOP = 2

/**
 * Truthful engine stop reasons, attested as the `coding_swarm_high_coord.stop.<reason>` counter the arena fairness
 * gate reads (`stopReasonFromCounters`): run budgets (`budget` / `max_turns`, from `stopReason(ctx)`), the no-LLM
 * floor finishing, the coordinator declaring nothing uncovered on consecutive passes, or an error escaping the run.
 */
type EngineStopReason =
  | 'budget'
  | 'max_turns'
  | 'floor_complete'
  | 'planner_exhausted'
  | 'engine_error'

function budgetStop(ctx: SwarmContext): EngineStopReason | null {
  const reason = stopReason(ctx)
  if (reason === null) return null
  if (reason !== 'budget' && reason !== 'max_turns')
    throw new Error(`unknown swarm stop '${reason}'`)
  return reason
}

function totals(ctx: SwarmContext) {
  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  for (const [oracle, n] of Object.entries(ctx.confirmedByOracle)) {
    confirmedCount += n
    if (isSwarmNonAuthzOracle(oracle)) nonAuthzConfirmedCount += n
  }
  return {
    confirmedCount,
    nonAuthzConfirmedCount,
    confirmedByOracle: { ...ctx.confirmedByOracle },
    distinct2xxOps: ctx.ok2xxOps.size,
    twoXxRate: ctx.sends > 0 ? ctx.sends2xx / ctx.sends : 0,
  }
}

/** A wire template (broker vault or host `/surface/` projection) awaiting a host-projected verification lead. */
interface ProjectedTemplate extends RuntimeWireTemplate {
  readonly personas2xx: readonly string[]
}

/**
 * Vault + surface wire templates + the coverage ledger's open frontier (`coverageFrontierTemplates`: repo route IR and
 * black-box response edges, e.g. `#next-action:<id>` ops), one per operation identity (`wireTemplateIdentity`:
 * `METHOD template` plus its protocol opId, so distinct Server Actions / RPC operations on one URL never collapse),
 * live 2xx personas merged.
 */
function surfaceTemplates(rt: HighCoordRuntime): ProjectedTemplate[] {
  const byOp = new Map<string, ProjectedTemplate>()
  const add = (t: RuntimeWireTemplate, personas2xx: readonly string[]): void => {
    if (!t.pathTemplate.startsWith('/')) return
    const key = wireTemplateIdentity(t)
    const prev = byOp.get(key)
    const merged = [...new Set([...(prev?.personas2xx ?? []), ...personas2xx])]
    byOp.set(key, { ...(prev ?? t), personas2xx: merged })
  }
  const vault = rt.vault.listTemplates()
  const surface = rt.surface.read()?.templates ?? []
  for (const t of vault) add(t, [])
  for (const t of surface) add(t, t.personas2xx)
  for (const t of coverageFrontierTemplates(rt.coverage, [...vault, ...surface])) add(t, [])
  return [...byOp.values()]
}

/** Worker brief of a host-projected lead: the coordinator has not analyzed the operation yet. */
function projectedBrief(t: ProjectedTemplate): string {
  return [
    'Host-projected surface lead (the coordinator is still decomposing the architecture): start from the wire shape.',
    'Run a control vs. variant persona differential on this operation, resolving path parameters from live',
    'responses first. If the observed behavior fits another kernel oracle better, settle that oracle instead;',
    'call finish when no differential exists.',
    t.personas2xx.length > 0 ? `Personas with a live 2xx replay: ${t.personas2xx.join(', ')}.` : '',
  ]
    .filter(Boolean)
    .join(' ')
}

/** A background planning pass, observed without ever leaving its rejection unhandled. */
interface PlanningPass {
  done: boolean
  posted: number
  error: { readonly err: unknown } | null
  settled: Promise<void>
}

function trackPlanning(run: Promise<number>): PlanningPass {
  const pass: PlanningPass = { done: false, posted: 0, error: null, settled: Promise.resolve() }
  pass.settled = run
    .then(
      n => void (pass.posted = n),
      (err: unknown) => void (pass.error = { err }),
    )
    .finally(() => void (pass.done = true))
  return pass
}

/** Leads posted and not yet claimed by a worker wave. */
const openLeadCount = (board: EscalationBoard): number =>
  [...board.leads.values()].filter(l => l.status === 'open').length

/**
 * One tool-less model call (shared `llm-route-triage.ts`) ranks the discovered route families BEFORE any lead is
 * projected or planned; the ranking lands on the board (planner digest order + worker claim priority). Fail-soft but
 * never silent: a skip / fallback keeps the structural order and is reported as `route_triage.*` counters + a fact.
 */
async function triageRouteFamilies(
  ctx: SwarmContext,
  discovered: readonly RuntimeWireTemplate[],
): Promise<void> {
  const { rt, board } = ctx
  const counter = (name: string, delta?: number): void =>
    rt.telemetry.recordCounter(`coding_swarm_high_coord.route_triage.${name}`, delta)
  if (!rt.llm) throw new Error('coding-swarm-high-coord: route triage attempted without rt.llm')
  if (budgetStop(ctx) !== null) {
    counter('skipped.budget')
    return
  }
  const result = await rankRouteFamiliesWithLlm({
    catalog: buildCompactRouteCatalog(discovered),
    callLlm: createRouteTriageCallerFromSwarmLlm(rt.llm),
  })
  counter('families_total', result.totalFamilies)
  counter('duration_ms', result.durationMs)
  if (result.skippedReason !== undefined) counter(`skipped.${result.skippedReason}`)
  if (result.fallbackReason !== undefined) counter(`fallback.${result.fallbackReason}`)
  if (result.unknownFamilies > 0) counter('unknown_families', result.unknownFamilies)
  if (result.ok && result.familyPriorityRanks.size > 0) {
    board.familyPriorityRanks = result.familyPriorityRanks
    counter('applied')
    counter('families_ranked', result.rankedCount)
  }
  // Full ranked order (top families first) or the structured skip / fallback reason; family strings only.
  board.postFact(describeRouteTriage(result))
}

/**
 * Concurrent execution + planning. Each iteration tops the open queue up to the pool's worker concurrency with
 * host-projected leads over the LIVE unvisited surface (coordinator batches already queued go first), runs one worker
 * wave, and when nothing is open parks until the background planning pass posts its next live batch or ends. A drained
 * queue after a finished pass starts a re-decomposition over the live surface; two consecutive empty passes with no
 * unvisited host operation left (or the run budget) end the run.
 */
async function dispatchWaves(
  ctx: SwarmContext,
  planner: LeadPlanner,
  deadlineMs: number | undefined,
): Promise<EngineStopReason> {
  const { rt, board } = ctx
  const discovered = surfaceTemplates(rt)
  await triageRouteFamilies(ctx, discovered)
  // Static build assets dropped; model-ranked families first (structural tier / interleave order breaks ties).
  rt.telemetry.recordCounter(
    'coding_swarm_high_coord.static_assets_filtered',
    discovered.length - prioritizeSurface(discovered, board.familyPriorityRanks).length,
  )
  /** Live host surface (re-read: workers grow the vault / surface mid-run) minus every visited or settled operation. */
  const unvisited = (): ProjectedTemplate[] =>
    prioritizeSurface(surfaceTemplates(rt), board.familyPriorityRanks).filter(
      t => !board.isOperationCovered(t.method, t.pathTemplate, t.opId),
    )
  // One run-scoped adaptive lane target across every wave (the shared engine controller): a wave projects one lead
  // per live lane, and work-item ramps inside a wave raise the next wave's width when burn rate leaves runway.
  const pool = createAdaptiveWorkerConcurrency({
    budgetUsd: ctx.budgetUsd,
    ...(deadlineMs !== undefined ? { deadlineMs } : {}),
    approvedHosts: rt.allowedOrigins?.length ?? 1,
    mountedRepos: rt.repo ? 1 : 0,
    spendUsd: () => rt.telemetry.spendUsd(),
    counter: (name, delta) => rt.telemetry.recordCounter(`coding_swarm_high_coord.${name}`, delta),
  })
  /** Returns the number of host-projected leads posted. */
  const project = (): number => {
    const pending = unvisited()
    // Anti-pileup: one wave prefers families no open lead targets yet, even under a rank-major queue.
    const busy = new Set(
      [...board.leads.values()].filter(l => l.status === 'open').map(l => leadFamilyOf(l)),
    )
    let open = openLeadCount(board)
    let posted = 0
    while (open < pool.target && pending.length > 0) {
      const t = takeFamilyDiverse(pending, busy)!
      const opId = t.opId ? { opId: t.opId } : {}
      board.addLead({
        oracle: FLOOR_DIFFERENTIAL_ORACLE,
        method: t.method,
        pathTemplate: t.pathTemplate,
        ...opId,
        brief: projectedBrief(t),
      })
      rt.telemetry.recordCounter('coding_swarm_high_coord.projected_leads')
      busy.add(leadFamilyOf(t))
      open += 1
      posted += 1
    }
    return posted
  }
  let planning = trackPlanning(planner.decompose(discovered))
  let emptyStreak = 0
  const loop = async (): Promise<EngineStopReason> => {
    for (;;) {
      if (planning.error) throw planning.error.err
      const budget = budgetStop(ctx)
      if (budget !== null) return budget
      // Unvisited surface (incl. operations discovered since the last pass) resets the planner's empty streak.
      if (project() > 0) emptyStreak = 0
      if (openLeadCount(board) > 0) {
        rt.telemetry.recordCounter('coding_swarm_high_coord.worker_waves')
        await runEscalationSwarm(ctx, pool)
        continue
      }
      if (!planning.done) {
        await Promise.race([planning.settled, board.whenLeadPosted()])
        continue
      }
      // Per-pass telemetry: every finished pass, its posted leads, and whether it came back empty.
      rt.telemetry.recordCounter('coding_swarm_high_coord.planning_passes')
      rt.telemetry.recordCounter('coding_swarm_high_coord.leads_planned', planning.posted)
      if (planning.posted === 0)
        rt.telemetry.recordCounter('coding_swarm_high_coord.planning_passes_empty')
      emptyStreak = planning.posted > 0 ? 0 : emptyStreak + 1
      // Reached only after `project()` found no unvisited host operation: the surface itself is exhausted.
      if (emptyStreak >= CONSECUTIVE_EMPTY_PLANS_TO_STOP) return 'planner_exhausted'
      // Replan over the live surface (not the run-start vault snapshot) so new operations reach the digest.
      planning = trackPlanning(planner.replan(surfaceTemplates(rt)))
    }
  }
  let stop: EngineStopReason
  try {
    stop = await loop()
  } finally {
    // No planner turn outlives the run's board: stop the pass, then wait for its in-flight turn to land.
    planner.halt()
    await planning.settled
  }
  if (planning.error) throw planning.error.err
  return stop
}

async function runCodingSwarmHighCoord(
  rt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<KovoEngineResult> {
  const hrt = rt as HighCoordRuntime
  const board = new EscalationBoard()
  const contextWindow = resolveProfileContextWindow(hrt.llm ? { model: hrt.llm.model } : undefined)
  const spillDir = mkdtempSync(join(tmpdir(), 'kovo-high-coord-'))
  // Stays `engine_error` unless a branch below reaches a deliberate stop: an escaping error is still reported.
  let stop: EngineStopReason = 'engine_error'
  const ctx: SwarmContext = {
    rt: hrt,
    board,
    target: cfg.target,
    budgetUsd: cfg.budgetUsd,
    ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
    contextWindow,
    toolOutputMaxBytes: resolveToolOutputMaxBytes(contextWindow),
    briefMaxBytes: resolveSwarmSessionBriefMaxBytes(contextWindow),
    spillDir,
    planner: null,
    turns: 0,
    spillSeq: 0,
    sends: 0,
    sends2xx: 0,
    sessions: 0,
    budgetExhausted: false,
    ok2xxOps: new Set(),
    confirmedByOracle: {},
    recorded: new Map(),
    checkpoints: new Map(),
  }
  try {
    const floor = await runSwarmDeterministicFloor({
      rt,
      personas: hrt.personas,
      target: cfg.target,
      ledger: ctx,
      shouldStop: () => stopReason(ctx) !== null,
      counterPrefix: 'coding_swarm_high_coord',
    })
    board.recordFloorConfirmations(floor.confirmations)
    board.postFact(floorSummaryFact(floor))
    if (!hrt.llm) {
      rt.telemetry.recordCounter('coding_swarm_high_coord.no_llm_floor_only')
      stop = budgetStop(ctx) ?? 'floor_complete'
    } else {
      const planner = new LeadPlanner(
        hrt,
        board,
        (messages, tools, effort, sessionId) => callLlm(ctx, messages, tools, effort, sessionId),
        rt.kernel.listOracles?.() ?? [],
        { contextWindow, toolOutputMaxBytes: ctx.toolOutputMaxBytes },
        (messages, sessionId) => syncTranscript(ctx, sessionId, messages),
      )
      ctx.planner = planner
      stop = await dispatchWaves(ctx, planner, cfg.deadlineMs)
    }
  } finally {
    rt.telemetry.recordCounter(`coding_swarm_high_coord.stop.${stop}`)
    rt.telemetry.recordCounter('coding_swarm_high_coord.coordinator_escalations', board.escalations)
    rt.telemetry.recordCounter('coding_swarm_high_coord.worker_sessions', ctx.sessions)
    rt.telemetry.recordCounter('coding_swarm_high_coord.coordinator_wakes', ctx.planner?.wakes ?? 0)
    await rt.transcript?.flush()
    board.dispose()
    ctx.recorded.clear()
    ctx.checkpoints.clear()
    rmSync(spillDir, { recursive: true, force: true })
  }
  return {
    engineId: CODING_SWARM_HIGH_COORD_ID,
    target: cfg.target,
    ...totals(ctx),
    turnsUsed: ctx.turns,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
  }
}

const engine: KovoEngine = Object.freeze({
  id: CODING_SWARM_HIGH_COORD_ID,
  experimental: true,
  run: runCodingSwarmHighCoord,
})

const manifestUrl = new URL('./EXPERIMENT.json', import.meta.url)
registerExperimentEngine(
  JSON.parse(readFileSync(manifestUrl, 'utf8')) as ExperimentManifest,
  engine,
)
