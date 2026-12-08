/**
 * Experiment `coding-swarm-high-coord` engine entry (C38 Wave 1 Challenger #3): a high-reasoning LeadCoordinator
 * (`reasoningEffort: 'high'`) decomposes the target architecture into surgical verification leads and re-plans
 * stuck leads from exact kernel `{ failedStage, reasonCode }` history, while parallel bulk execution workers
 * (`reasoningEffort: 'medium'`) run the briefs through the host broker and the 2-round confirmation kernel.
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
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { registerExperimentEngine } from '../registry.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import {
  floorSummaryFact,
  isSwarmNonAuthzOracle,
  runSwarmDeterministicFloor,
} from '../../engine/coding-swarm/swarm-floor.ts'
import { callLlm, runEscalationSwarm, stopReason, syncTranscript } from './escalation-swarm.ts'
import type { SwarmContext } from './escalation-swarm.ts'
import { EscalationBoard, LeadPlanner } from './lead-planner.ts'
import type { HighCoordRuntime } from './lead-planner.ts'

const CODING_SWARM_HIGH_COORD_ID = 'coding-swarm-high-coord'
/** Planner-declared exhaustion: one empty pass may be a fluke, a second consecutive one means nothing uncovered remains. */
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
      // Budget-driven planning loop: every time the lead queue drains with USD / turn budget left, the coordinator
      // re-decomposes the uncovered surface on the same append-only conversation. Bounded only by `stopReason`
      // (operator USD / turn budget) or the coordinator itself emitting no new leads on consecutive passes.
      let leads = await planner.decompose(rt.vault.listTemplates())
      let emptyStreak = 0
      for (;;) {
        rt.telemetry.recordCounter('coding_swarm_high_coord.leads_planned', leads)
        if (leads > 0) await runEscalationSwarm(ctx)
        emptyStreak = leads > 0 ? 0 : emptyStreak + 1
        const budget = budgetStop(ctx)
        if (budget !== null || emptyStreak >= CONSECUTIVE_EMPTY_PLANS_TO_STOP) {
          stop = budget ?? 'planner_exhausted'
          break
        }
        leads = await planner.replan()
      }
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
