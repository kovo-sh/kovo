/**
 * Experiment `coding-swarm-high-coord` engine entry (C38 Wave 1 Challenger #3): a high-reasoning LeadCoordinator
 * (`reasoningEffort: 'high'`) decomposes the target architecture into surgical verification leads and re-plans
 * stuck leads from exact kernel `{ failedStage, reasonCode }` history, while parallel bulk execution workers
 * (`reasoningEffort: 'medium'`) run the briefs through the host broker and the 2-round confirmation kernel.
 *
 * Works white-box (`rt.repo`) and black-box (`repo: null`); every confirmation is kernel-settled. The run stops on
 * the operator USD budget (`telemetry.spendUsd()`), `cfg.maxTurns`, or `rt.signal`. Without an LLM the engine
 * still runs the shared deterministic floor (GET liveness of parameter-free vault templates) for 2xx coverage.
 * Exports `codingSwarmHighCoordEngine` only; `registry.ts` registers it with `EXPERIMENT.json` (no import cycle).
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { resolveToolOutputMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import type {
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import { isNonAuthzOracle } from '../../verify/compiler/non-authz-trace-verify.ts'
import { callLlm, runEscalationSwarm, stopReason } from './escalation-swarm.ts'
import type { SwarmContext } from './escalation-swarm.ts'
import { EscalationBoard, LeadPlanner } from './lead-planner.ts'
import type { HighCoordRuntime } from './lead-planner.ts'

const CODING_SWARM_HIGH_COORD_ID = 'coding-swarm-high-coord'

const sleepMs = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms))

/** Deterministic floor shared with `--no-llm`: GET liveness of every parameter-free read template. */
async function livenessFloor(ctx: SwarmContext): Promise<void> {
  const persona = ctx.rt.personas?.find(p => p.authenticated)?.id ?? 'anonymous'
  for (const t of ctx.rt.vault.listTemplates()) {
    if (stopReason(ctx)) return
    if (t.method.toUpperCase() !== 'GET' || t.pathTemplate.includes('{')) continue
    const res = await ctx.rt.broker.send(persona, {
      method: 'GET',
      url: new URL(t.pathTemplate, ctx.target).toString(),
    })
    ctx.sends += 1
    if (res.status >= 200 && res.status < 300) {
      ctx.sends2xx += 1
      ctx.ok2xxOps.add(`GET ${t.pathTemplate}`)
    }
  }
}

function totals(ctx: SwarmContext) {
  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  for (const [oracle, n] of Object.entries(ctx.confirmedByOracle)) {
    confirmedCount += n
    if (isNonAuthzOracle(oracle)) nonAuthzConfirmedCount += n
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
  const ctx: SwarmContext = {
    rt: hrt,
    board,
    target: cfg.target,
    budgetUsd: cfg.budgetUsd,
    ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
    contextWindow,
    toolOutputMaxBytes: resolveToolOutputMaxBytes(contextWindow),
    spillDir,
    sleepMs,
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
    await livenessFloor(ctx)
    if (!hrt.llm) {
      rt.telemetry.recordCounter('coding_swarm_high_coord.no_llm_floor_only')
    } else {
      const planner = new LeadPlanner(
        hrt,
        board,
        (messages, tools, effort, sessionId) => callLlm(ctx, messages, tools, effort, sessionId),
        rt.kernel.listOracles?.() ?? [],
      )
      ctx.planner = planner
      const leads = await planner.decompose(rt.vault.listTemplates())
      rt.telemetry.recordCounter('coding_swarm_high_coord.leads_planned', leads)
      if (leads > 0) await runEscalationSwarm(ctx)
    }
  } finally {
    rt.telemetry.recordCounter('coding_swarm_high_coord.coordinator_escalations', board.escalations)
    rt.telemetry.recordCounter('coding_swarm_high_coord.worker_sessions', ctx.sessions)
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

export const codingSwarmHighCoordEngine: KovoEngine = Object.freeze({
  id: CODING_SWARM_HIGH_COORD_ID,
  experimental: true,
  run: runCodingSwarmHighCoord,
})
