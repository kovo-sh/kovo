/**
 * Experiment `coding-swarm-coord-v2` engine entry (bitter-lesson challenger, `CHALLENGER-COORD-SWARM: a`): ONE LLM
 * coordinator maps the target's real architecture itself with universal read-only workspace tools and dispatches a
 * dynamic swarm of the shared production coding workers (`runMinimalCodingWorker`: `kovo-run` explore / `--prove`,
 * `kovo.browser`, `kovo.fetchPageBundles`, the untouched confirmation kernel) onto areas it chose. Zero host
 * route-bucketing: no coverage-ledger obligation claims, no route triage, no framework-specific harvesting — the host
 * owns only budgets, the adaptive slot controller (`createAdaptiveWorkerConcurrency`), auth custody and the kernel.
 *
 * Mode parity: the shared deterministic floor (`runSwarmDeterministicFloor`) runs FIRST in both `--no-llm` and agentic
 * mode into the same run ledger; its kernel confirmations land on the board (receipts cited, never re-proved). With a
 * model bound, the coordinator swarm then runs on top (strictly additive).
 *
 * Stops: the coordinator's own `finish` (`finished`), the run gate (`usd_budget` / `turn_budget` / `deadline`), the
 * upstream run signal (`upstream_aborted`), the coordinator's context window (`coordinator_context_full`), `--no-llm`
 * (`floor_complete`) or a failure (`worker_failed` / `coordinator_failed`, rethrown: never a partial scored result).
 * Each is attested as the `coding_swarm_coord_v2.stop.<reason>` counter the arena fairness gate reads.
 *
 * Registers itself in the quarantined experiment registry on import; only `scripts/arena-race.ts` and tests import
 * this module (1-way fence). Exports nothing.
 */
import { readFileSync } from 'node:fs'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { resolveToolOutputMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import { createTurnGate } from '../../core/budgets/turn-gate.ts'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { ensureRunScratchRoot } from '../../core/scratch/run-scratch-root.ts'
import { MinimalSwarmBoard } from '../../engine/coding-swarm/board.ts'
import {
  floorSummaryFact,
  isSwarmNonAuthzOracle,
  runSwarmDeterministicFloor,
} from '../../engine/coding-swarm/swarm-floor.ts'
import { assertNever } from '../../engine/coding-swarm/seam-contracts.ts'
import { createSwarmRunLedger } from '../../engine/coding-swarm/worker-loop.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmRunLedger,
} from '../../engine/coding-swarm/worker-loop.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import { createAdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import { registerExperimentEngine } from '../registry.ts'
import { runCoordinator } from './coordinator-loop.ts'
import type { CoordinatorResult, CoordinatorStop } from './coordinator-loop.ts'

const CODING_SWARM_COORD_V2_ID = 'coding-swarm-coord-v2'
const COUNTER_PREFIX = 'coding_swarm_coord_v2'
/** Board identity of the deterministic floor's kernel confirmations. */
const FLOOR_ID = 'floor'
const FLOOR_AREA = 'deterministic-floor'

interface RunGate {
  readonly signal: AbortSignal
  /** First recorded stop reason (`null` while the run is live). */
  reason(): string | null
  stop(reason: string): false
  withinBudget(): boolean
}

function createRunGate(rt: KovoScanRuntime, cfg: KovoEngineConfig, now: () => number): RunGate {
  const controller = new AbortController()
  let reason: string | null = null
  const stop = (r: string): false => {
    if (!controller.signal.aborted) {
      reason = r
      controller.abort(new Error(`${CODING_SWARM_COORD_V2_ID} stopped: ${r}`))
    }
    return false
  }
  return {
    signal: controller.signal,
    reason: () => reason,
    stop,
    withinBudget() {
      if (controller.signal.aborted) return false
      if (rt.telemetry.spendUsd() >= cfg.budgetUsd) return stop('usd_budget')
      if (cfg.deadlineMs !== undefined && now() >= cfg.deadlineMs) return stop('deadline')
      return true
    },
  }
}

/** Floor confirmations onto the board (cited by workers); a duplicate keeps the ledger equal to the board. */
async function runFloor(
  srt: MinimalSwarmRuntime,
  cfg: KovoEngineConfig,
  board: MinimalSwarmBoard,
  ledger: SwarmRunLedger,
  gate: RunGate,
  counter: (name: string, delta?: number) => void,
): Promise<string> {
  const floor = await runSwarmDeterministicFloor({
    rt: srt,
    personas: srt.personas,
    target: cfg.target,
    ledger,
    shouldStop: () => !gate.withinBudget(),
    counterPrefix: COUNTER_PREFIX,
  })
  for (const c of floor.confirmations) {
    const posted = board.markConfirmed(FLOOR_ID, FLOOR_AREA, {
      oracle: c.oracle,
      subject: c.opId,
      receiptId: c.receiptId,
    })
    if (posted) continue
    ledger.confirmedByOracle[c.oracle] = (ledger.confirmedByOracle[c.oracle] ?? 1) - 1
    counter('floor.confirmed_duplicate')
  }
  const summary = floorSummaryFact(floor)
  board.postFact(FLOOR_ID, FLOOR_AREA, summary)
  return summary
}

interface SwarmRunInput {
  readonly srt: MinimalSwarmRuntime
  readonly cfg: KovoEngineConfig
  readonly llm: SwarmLlmPort
  readonly board: MinimalSwarmBoard
  readonly ledger: SwarmRunLedger
  readonly gate: RunGate
  readonly failures: unknown[]
  readonly floorSummary: string
  readonly counter: (name: string, delta?: number) => void
  readonly now: () => number
}

/** The coordinator swarm inside a run-scoped scratch root (persistent under the run scratch dir, else removed). */
async function runCoordinatorSwarm(i: SwarmRunInput): Promise<CoordinatorResult> {
  const { srt, cfg, llm, gate, counter } = i
  const contextWindow = resolveProfileContextWindow({
    model: llm.model,
    ...(llm.contextWindow !== undefined ? { contextWindow: llm.contextWindow } : {}),
  })
  const runRoot = srt.runScratchDir ? ensureRunScratchRoot(srt.runScratchDir) : null
  const scratchRoot = await mkdtemp(join(runRoot ?? tmpdir(), `${CODING_SWARM_COORD_V2_ID}-`))
  const origins = srt.allowedOrigins ?? [new URL(cfg.target).origin]
  try {
    const admitTurn = createTurnGate({
      ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
      withinBudget: () => gate.withinBudget(),
      onTurnBudget: () => gate.stop('turn_budget'),
    })
    // Budget + window sized initial slots; the measured burn window starts now (after the `$0` floor).
    const pool = createAdaptiveWorkerConcurrency({
      budgetUsd: cfg.budgetUsd,
      ...(cfg.deadlineMs !== undefined ? { deadlineMs: cfg.deadlineMs } : {}),
      approvedHosts: origins.length,
      mountedRepos: srt.repo ? 1 : 0,
      spendUsd: () => srt.telemetry.spendUsd(),
      counter,
    })
    return await runCoordinator({
      rt: srt,
      llm,
      board: i.board,
      ledger: i.ledger,
      target: cfg.target,
      sessionPrefix: srt.runId ?? CODING_SWARM_COORD_V2_ID,
      signal: gate.signal,
      admitTurn,
      pool,
      budgetUsd: cfg.budgetUsd,
      deadline:
        cfg.deadlineMs !== undefined
          ? { kind: 'at', deadlineMs: cfg.deadlineMs }
          : { kind: 'none' },
      contextWindow,
      toolOutputMaxBytes: resolveToolOutputMaxBytes(contextWindow),
      scratchRoot,
      facts: {
        target: cfg.target,
        origins,
        personas: srt.personas ?? [],
        oracles: srt.kernel.listOracles?.() ?? [],
        sourceMounted: srt.repo !== null,
        floorSummary: i.floorSummary,
      },
      counter,
      failRun: (err, reason) => {
        i.failures.push(err)
        gate.stop(reason)
      },
      now: i.now,
    })
  } finally {
    if (runRoot === null) await rm(scratchRoot, { recursive: true, force: true })
  }
}

/** The run's stop counter for a coordinator that returned (`null` = `--no-llm` floor only); exhaustive over its stops. */
function coordinatorStopReason(stop: CoordinatorStop | null): string {
  switch (stop) {
    case null:
      return 'floor_complete'
    case 'context_full':
      return 'coordinator_context_full'
    case 'refused':
      return 'budget'
    case 'finished':
    case 'aborted':
      return 'finished'
    default:
      return assertNever(stop, 'CoordinatorStop')
  }
}

/** Every worker's kernel confirmation must be on the board, and the ledger total must equal the board's. */
function reconcile(
  board: MinimalSwarmBoard,
  ledger: SwarmRunLedger,
  result: CoordinatorResult | null,
): Error[] {
  const onBoard = board.confirmations()
  const errors: Error[] = []
  const workerConfirmed = result?.reports.reduce((n, r) => n + r.confirmedCount, 0) ?? 0
  const workerOnBoard = onBoard.filter(e => e.workerId !== FLOOR_ID).length
  if (workerConfirmed !== workerOnBoard)
    errors.push(new Error(`worker confirmations (${workerConfirmed}) != board (${workerOnBoard})`))
  const ledgerTotal = Object.values(ledger.confirmedByOracle).reduce((a, n) => a + n, 0)
  if (ledgerTotal !== onBoard.length)
    errors.push(new Error(`ledger confirmations (${ledgerTotal}) != board (${onBoard.length})`))
  return errors
}

async function runCodingSwarmCoordV2(
  rt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<KovoEngineResult> {
  const srt = rt as MinimalSwarmRuntime
  const now = Date.now
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`${COUNTER_PREFIX}.${name}`, delta)
  const board = new MinimalSwarmBoard(omittedBytes => {
    counter('board.text_truncated')
    counter('board.text_truncated_bytes', omittedBytes)
  })
  const ledger = createSwarmRunLedger()
  const gate = createRunGate(rt, cfg, now)
  const failures: unknown[] = []
  let result: CoordinatorResult | null = null
  let stop = 'engine_error'
  const upstreamAbort = () => gate.stop('upstream_aborted')
  if (cfg.signal?.aborted) upstreamAbort()
  else cfg.signal?.addEventListener('abort', upstreamAbort, { once: true })
  try {
    const floorSummary = await runFloor(srt, cfg, board, ledger, gate, counter)
    const llm = srt.llm ?? null
    if (llm === null) {
      counter('no_llm_floor_only')
    } else {
      const input = { srt, cfg, llm, board, ledger, gate, failures, floorSummary, counter, now }
      result = await runCoordinatorSwarm(input)
    }
    failures.push(...reconcile(board, ledger, result))
    stop = gate.reason() ?? coordinatorStopReason(result?.stop ?? null)
    if (failures.length > 0) {
      const reasons = failures.map(f => (f instanceof Error ? f.message : String(f))).join('; ')
      throw new AggregateError(
        failures,
        `${CODING_SWARM_COORD_V2_ID}: ${failures.length} failure(s): ${reasons}`,
      )
    }
  } finally {
    cfg.signal?.removeEventListener('abort', upstreamAbort)
    if (failures.length > 0) stop = gate.reason() ?? 'engine_error'
    counter(`stop.${stop}`)
    gate.stop('run_end')
    await rt.transcript?.flush()
    board.dispose()
  }
  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  for (const [oracle, n] of Object.entries(ledger.confirmedByOracle)) {
    confirmedCount += n
    if (isSwarmNonAuthzOracle(oracle)) nonAuthzConfirmedCount += n
  }
  return {
    engineId: CODING_SWARM_COORD_V2_ID,
    target: cfg.target,
    confirmedCount,
    nonAuthzConfirmedCount,
    confirmedByOracle: { ...ledger.confirmedByOracle },
    distinct2xxOps: ledger.ok2xxOps.size,
    twoXxRate: ledger.sends > 0 ? ledger.sends2xx / ledger.sends : 0,
    turnsUsed: ledger.turns,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
  }
}

const engine: KovoEngine = Object.freeze({
  id: CODING_SWARM_COORD_V2_ID,
  experimental: true,
  run: runCodingSwarmCoordV2,
})

registerExperimentEngine(
  JSON.parse(
    readFileSync(new URL('./EXPERIMENT.json', import.meta.url), 'utf8'),
  ) as ExperimentManifest,
  engine,
)
