/**
 * Experiment `coding-swarm-accelerated` (C38 Challenger: pre-seeded area-and-oracle swarm) engine entry.
 *
 *   1. $0 surface seeding (`seedSurface`): the host's `/surface/` read-back (wire templates, role denials, repo-test
 *      routes, and the projected `git-priority-hints.json` + `ghsa-variant-leads.json` priority hints) plus the broker
 *      vault fold into four DISJOINT area-and-oracle packets (`authz_tenancy`, `query_and_expr`, `file_and_oob`,
 *      `session_and_state`) with a starvation repair pass, in white-box and black-box (`repo: null`) runs alike.
 *   2. Mode parity: the shared deterministic floor (`runSwarmDeterministicFloor`) runs FIRST in both `--no-llm` and
 *      agentic mode, writing into the run ledger; its kernel receipts are cited to the workers (never re-proved).
 *   3. Agentic route triage (model bound): one tool-less model call (`triageSeededSurface`, shared
 *      `rankRouteFamiliesWithLlm`) ranks the static-asset-free route families before any area worker starts; the
 *      ranking leads packet, shard, and frontier order (structural order on ties, skips, and failures).
 *   4. Agentic increment (model bound): concurrent append-only area specialists (`runAreaWorkers`), sized by the
 *      registered workload-scaled run worker concurrency (at least one per packet; extra slots split the most-loaded
 *      packets into disjoint shards), with registered spill / overflow-checkpoint budgets and exact kernel rejection
 *      feedback. A finished packet is a pass, not the end: while the budget admits turns each worker refills from the
 *      run-shared `SurfaceFrontier` (other area lenses, newly observed surface, sibling confirmations) until it is
 *      drained and the worker signals exhaustion on two consecutive passes, or the operator budget stops the run.
 *
 * Every scored confirmation is an `rt.kernel` verdict carrying a host-minted receipt id. Worker failures are classified
 * structurally: only a typed host `LlmUpstreamHttpError` with a pool-failover status (the priority pool already walked
 * every profile) retires that worker alone, recorded per area + status (`worker.failed_isolated.<area>.http_<status>`)
 * and attested as the engine stop `worker_degraded`. Any other throw (host I/O, transcript, tool invariant, HTTP 400)
 * or a total outage aborts the siblings and fails the run closed as `worker_failed` with an `AggregateError` of every
 * cause. Spend is bounded by the operator budget (`cfg.budgetUsd` vs `telemetry.spendUsd()`, optional
 * `cfg.maxTurns`) through one shared gate + `AbortSignal`. Registers itself in the quarantined experiment registry on
 * import (same path as the sibling swarms); only `scripts/arena-race.ts` and tests import this module (1-way fence).
 * Exports nothing.
 */
import { mkdtemp, rm } from 'node:fs/promises'
import { readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { resolveToolOutputMaxBytes } from '../../core/budgets/run-safety-budgets-llm.ts'
import {
  isProfileFailoverStatus,
  LlmUpstreamHttpError,
} from '../../core/ports/kovo-scan-runtime.ts'
import type {
  ExperimentManifest,
  KovoEngine,
  KovoEngineConfig,
  KovoEngineResult,
  KovoScanRuntime,
} from '../../core/ports/kovo-scan-runtime.ts'
import { resolveProfileContextWindow } from '../../provider-runtime-policy.ts'
import { createAdaptiveWorkerConcurrency } from '../../run-safety-budgets.ts'
import { registerExperimentEngine } from '../registry.ts'
import {
  isSwarmNonAuthzOracle,
  runSwarmDeterministicFloor,
} from '../../engine/coding-swarm/swarm-floor.ts'
import type { SwarmFloorResult } from '../../engine/coding-swarm/swarm-floor.ts'
import { AcceleratedRunStop, areaWorkerTools } from './area-tools.ts'
import { createTurnGate } from '../../core/budgets/turn-gate.ts'
import type {
  AcceleratedRunLedger,
  AcceleratedStopReason,
  AcceleratedWorkerRuntime,
} from './area-tools.ts'
import { runAreaWorkers } from './area-workers.ts'
import type { AcceleratedLlmPort, AreaWorkerFailure } from './area-workers.ts'
import { seedSurface, SurfaceFrontier, triageSeededSurface } from './surface-seeder.ts'
import type { SeededSurface } from './surface-seeder.ts'
import type { RouteTriageCaller } from '../../core/coverage/llm-route-triage.ts'

const CODING_SWARM_ACCELERATED_ID = 'coding-swarm-accelerated'
const COUNTER_PREFIX = 'coding_swarm_accelerated'

/** Structural hosted-runtime view: the bound model port (absent / `null` = `--no-llm`). */
interface AcceleratedEngineRuntime extends AcceleratedWorkerRuntime {
  readonly llm?: AcceleratedLlmPort | null
}

async function runCodingSwarmAccelerated(
  rt: KovoScanRuntime,
  cfg: KovoEngineConfig,
): Promise<KovoEngineResult> {
  const art = rt as AcceleratedEngineRuntime
  const counter = (name: string, delta = 1) =>
    rt.telemetry.recordCounter(`${COUNTER_PREFIX}.${name}`, delta)
  const ledger: AcceleratedRunLedger = {
    turns: 0,
    sends: 0,
    sends2xx: 0,
    ok2xxOps: new Set(),
    confirmedByOracle: {},
    receipts: new Set(),
  }
  const controller = new AbortController()

  // Budget / run-end stops are graceful (in-flight tool errors stay structured results); `worker_failed` is hard.
  const stop = (reason: AcceleratedStopReason): false => {
    if (!controller.signal.aborted) {
      counter(`stop.${reason}`)
      controller.abort(new AcceleratedRunStop(CODING_SWARM_ACCELERATED_ID, reason))
    }
    return false
  }
  // One operator gate for both phases: abort + USD budget always; the turn budget only meters LLM turns.
  const withinBudget = (): boolean => {
    if (controller.signal.aborted) return false
    return rt.telemetry.spendUsd() >= cfg.budgetUsd ? stop('usd_budget') : true
  }
  // Shared atomic reservation (before `complete()`): concurrent area workers never overshoot `maxTurns`.
  const admitTurn = createTurnGate({
    ...(cfg.maxTurns !== undefined ? { maxTurns: cfg.maxTurns } : {}),
    withinBudget,
    onTurnBudget: () => stop('turn_budget'),
  })

  try {
    const seeded = seedSurface(art)
    const floor = await runSwarmDeterministicFloor({
      rt,
      personas: seeded.personas,
      target: cfg.target,
      ledger,
      shouldStop: () => !withinBudget(),
      counterPrefix: COUNTER_PREFIX,
    })
    for (const c of floor.confirmations) ledger.receipts.add(c.receiptId)
    counter('floor.confirmed', floor.confirmations.length)
    const llm = art.llm ?? null
    if (llm) {
      // One tool-less route-family triage call BEFORE area workers start (ranks lead the initial assignment).
      const ranked = withinBudget()
        ? await triageSeededSurface(art, routeTriageCaller(llm), seeded)
        : seeded
      await runAgentic(llm, ranked, floor)
    }
  } finally {
    stop('run_end')
    await rt.transcript?.flush()
  }

  /** Agentic increment on top of the floor: concurrent area specialists sharing the run ledger. */
  async function runAgentic(
    llm: AcceleratedLlmPort,
    seeded: SeededSurface,
    floor: SwarmFloorResult,
  ): Promise<void> {
    const contextWindow = resolveProfileContextWindow({ model: llm.model })
    // Run-scoped scratch (packets, spills, checkpoints), removed deterministically once every worker settled.
    const scratchRoot = await mkdtemp(join(tmpdir(), `${CODING_SWARM_ACCELERATED_ID}-`))
    const frontier = new SurfaceFrontier(art, seeded)
    // Shared adaptive lanes (`KOVO_WORKER_CONCURRENCY` pins them): budget + window sized initial shards, live ramp.
    const pool = createAdaptiveWorkerConcurrency({
      budgetUsd: cfg.budgetUsd,
      ...(cfg.deadlineMs !== undefined ? { deadlineMs: cfg.deadlineMs } : {}),
      approvedHosts: (art.allowedOrigins ?? [new URL(cfg.target).origin]).length,
      mountedRepos: art.repo ? 1 : 0,
      spendUsd: () => rt.telemetry.spendUsd(),
      counter,
    })
    try {
      const { results, failures } = await runAreaWorkers(
        {
          rt: art,
          llm,
          seeded,
          ledger,
          floor,
          tools: areaWorkerTools(
            art,
            seeded.personas.map(p => p.id),
          ),
          target: cfg.target,
          scratchRoot,
          signal: controller.signal,
          admitTurn,
          contextWindow,
          toolOutputMaxBytes: resolveToolOutputMaxBytes(contextWindow),
          frontier,
          pool,
        },
        // Per-worker isolation is earned only by a typed upstream outage; anything else aborts the siblings.
        failure => {
          counter('worker.failed')
          if (upstreamOutageStatus(failure) === null) stop('worker_failed')
        },
      )
      for (const r of results) {
        counter(`worker.${r.area}.turns`, r.turns)
        counter(`worker.${r.area}.tool_calls`, r.toolCalls)
        counter(`worker.${r.area}.confirmed`, r.confirmed.length)
        counter(`worker.${r.area}.rejected`, r.rejected.length)
        counter('worker.spills', r.spills)
        counter('worker.checkpoints', r.checkpoints)
        counter(`worker.${r.area}.continuations`, r.continuations)
      }
      const fatal = failures.filter(f => upstreamOutageStatus(f) === null)
      if (fatal.length > 0 || (failures.length > 0 && results.length === 0)) {
        stop('worker_failed')
        for (const f of fatal) counter(`worker.failed_fatal.${f.area}`)
        // Name every failure's own reason (fatal first): a bare count masks e.g. an upstream HTTP 400 cause.
        const reasons = [...fatal, ...failures.filter(f => !fatal.includes(f))]
          .map(f => `${f.area}: ${f.error instanceof Error ? f.error.message : String(f.error)}`)
          .join('; ')
        throw new AggregateError(
          failures.map(f => f.error),
          `${CODING_SWARM_ACCELERATED_ID}: ${failures.length} of ${failures.length + results.length} worker(s) ` +
            `failed (${fatal.length} non-isolatable); aborted: ${reasons}`,
        )
      }
      for (const f of failures)
        counter(`worker.failed_isolated.${f.area}.http_${upstreamOutageStatus(f)}`)
      if (failures.length > 0) {
        counter('worker.failed_isolated', failures.length)
        stop('worker_degraded')
      }
    } finally {
      frontier.dispose()
      await rm(scratchRoot, { recursive: true, force: true })
    }
  }

  let confirmedCount = 0
  let nonAuthzConfirmedCount = 0
  for (const [oracle, n] of Object.entries(ledger.confirmedByOracle)) {
    confirmedCount += n
    if (isSwarmNonAuthzOracle(oracle)) nonAuthzConfirmedCount += n
  }
  return {
    engineId: CODING_SWARM_ACCELERATED_ID,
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

/** Adapt the accelerated LLM port to the shared triage caller: one tool-less system + user completion. */
function routeTriageCaller(llm: AcceleratedLlmPort): RouteTriageCaller {
  return async ({ system, user }) => {
    const res = await llm.complete({
      messages: [
        { role: 'system', content: system },
        { role: 'user', content: user },
      ],
      tools: [],
      toolChoice: 'auto',
    })
    return res.text
  }
}

/**
 * The upstream status of a worker retired by an LLM provider outage the priority pool could not route around (typed
 * host `LlmUpstreamHttpError` with a pool-failover status), else `null`: every other failure is non-isolatable.
 */
function upstreamOutageStatus(failure: AreaWorkerFailure): number | null {
  const { error } = failure
  return error instanceof LlmUpstreamHttpError && isProfileFailoverStatus(error.status)
    ? error.status
    : null
}

const engine: KovoEngine = Object.freeze({
  id: CODING_SWARM_ACCELERATED_ID,
  experimental: true,
  run: runCodingSwarmAccelerated,
})

const manifestUrl = new URL('./EXPERIMENT.json', import.meta.url)
registerExperimentEngine(
  JSON.parse(readFileSync(manifestUrl, 'utf8')) as ExperimentManifest,
  engine,
)
