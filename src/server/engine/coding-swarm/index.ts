/**
 * Production engine entry (C38 W3): `RunSession`'s LLM turn source runs the promoted coding swarm
 * (`coordinator-engine.ts`, `codingSwarmEngine`) — or any injected `KovoEngine` — over the live execution seam. The bridge
 * (`seam-runtime-bridge.ts`) binds the engine's `KovoScanRuntime` ports to the run's broker, kernel, `FindingSink`,
 * durable transcript and worker shell pool; this module owns the lifecycle and the Layer 1/2 event contract:
 *
 *   - resources close BEFORE completion is reported (durable transcript flushed + closed, sandbox turns aborted, the
 *     seam's worker shell pool + repo bash closed) and the run's `rt.surfaceLedger` is checkpointed onto its durable frontier, so
 *     `closeRunSession` summarizes it in `reports.body.coverageSummary` and a resumed run's bridge reads it back;
 *   - `v9.option7.completed` (+ `seam.onComplete`) or `v9.option7.failed` (+ `seam.onError`, carrying the typed
 *     `settlement` of `run-failure-settlement.ts`) is emitted once; a failed run still reports the bridge's measured
 *     `brokerRefusals` / `engineCounters` (snapshotted before close);
 *   - both events carry the measured per-role LLM cost (`roleCost`, `types.ts`: Root vs sub-worker spend and cached
 *     input shares; all-zero without an LLM port) and the seam's required run metrics (`getMetrics`), whose
 *     `terminationReason` is reported verbatim; `v9.option7.completed` carries the typed `terminalDisposition`
 *     (`TerminalDisposition`, `null` for an engine that reported none) and the run result its measured prefix-cache
 *     hit turns and peak live-agent concurrency; both events carry the structured measured `stopReason`
 *     (`coding_swarm.stop.<reason>`, `null` when the engine reported none) and live counters are checkpointed
 *     meanwhile (`v9.option7.counters_checkpoint`) so a killed run keeps them.
 */
import type { KovoEngine, KovoEngineResult } from '../../core/ports/kovo-scan-runtime.ts'
import type { V9Option7ExecutionSeam, V9Option7RunRef } from '../index.ts'
import { codingSwarmEngine } from './coordinator-engine.ts'
import { hiddenText, hideSecrets } from '../../core/redact/hidden-text.ts'
import { tryRecordEvent } from '../../core/fx/try-store.ts'
import { runProviderCircuitSnapshot } from '../run-provider-circuit.ts'
import { swarmRunFailureSettlement } from './run-failure-settlement.ts'
import { initialToolCounts } from '../tools/index.ts'
import {
  buildCodingSwarmRuntimeFromSeam,
  seamFailureMessage,
  type SeamBridgeSnapshot,
  type SeamRuntimeBridge,
} from './seam-runtime-bridge.ts'
import {
  createSwarmRoleMeter,
  EMPTY_SWARM_ROLE_BREAKDOWN,
  PEAK_CONCURRENCY_COUNTER,
  PREFIX_CACHE_HIT_TURNS_COUNTER,
  stopReasonOf,
  swarmRoleCostOf,
  terminalDispositionOf,
  swarmStopReasonOf,
  type SwarmRoleCost,
} from './types.ts'

export { buildCodingSwarmRuntimeFromSeam }

type SeamRunResult = Parameters<NonNullable<V9Option7ExecutionSeam['onComplete']>>[0]

interface EngineRunOutcome {
  readonly result: KovoEngineResult
  readonly snapshot: SeamBridgeSnapshot
  readonly roleCost: SwarmRoleCost
}

/** Close the seam-owned resources (worker shell pool); a close failure is reported, never swallowed. */
async function closeSeamResources(seam: V9Option7ExecutionSeam, runId: string): Promise<void> {
  const closers: [string, (() => Promise<void>) | undefined][] = [
    ['v9.worker_shell_pool.error', seam.swarmRuntime?.closeWorkerShellPool],
  ]
  for (const [kind, close] of closers) {
    if (!close) continue
    try {
      await close()
    } catch (err) {
      tryRecordEvent(seam.storage, runId, kind, `close failed: ${seamFailureMessage(err)}`, {})
    }
  }
}

/** Failure diagnostics: the bridge snapshot taken BEFORE `close()` releases its per-run counters. */
interface EngineFailureDiagnostics {
  snapshot: SeamBridgeSnapshot | null
  roleCost: SwarmRoleCost
}

async function runEngineBody(
  engine: KovoEngine,
  seam: V9Option7ExecutionSeam,
  run: V9Option7RunRef,
  diag: EngineFailureDiagnostics,
): Promise<EngineRunOutcome> {
  let bridge: SeamRuntimeBridge | null = null
  const roleMeter = createSwarmRoleMeter()
  try {
    bridge = buildCodingSwarmRuntimeFromSeam(seam, run)
    if (bridge.runtime.llm === null) {
      // Surfaced, never silent: without a seam LLM port the engine fails the run closed.
      const detail = { engineId: engine.id }
      const msg = hiddenText`Kovo Swarm (${hideSecrets(engine.id, [])}) has no seam LLM port: the run fails closed.`
      seam.storage.event(run.id, 'v9.option7.llm_unbound', msg, detail)
    }
    const { llm } = bridge.runtime
    const runtime = llm
      ? { ...bridge.runtime, llm: roleMeter.wrap(llm), roleMeter }
      : bridge.runtime
    const result = await engine.run(runtime, bridge.config)
    const snapshot = await bridge.close()
    return { result, snapshot, roleCost: roleMeter.snapshot() }
  } catch (err) {
    diag.snapshot = bridge?.snapshot() ?? null
    diag.roleCost = roleMeter.snapshot()
    throw err
  } finally {
    // A bridge that fails to close must not leave the worker containers running.
    try {
      await bridge?.close()
    } finally {
      await closeSeamResources(seam, run.id)
    }
  }
}

/**
 * `turnsUsed > 0 => durableTranscriptTurns > 0 && durableTranscriptTurns === recorded rows`: every row handed to the
 * durable writer must be commit-ACKed, so a refused later batch is never masked by an earlier committed row.
 */
function transcriptDurabilityOk(turnsUsed: number, snapshot: SeamBridgeSnapshot): boolean {
  const d = snapshot.transcriptDurability
  if (turnsUsed === 0) return true
  return snapshot.durableTranscriptTurns > 0 && d.dropped === 0 && d.committed === d.recorded
}

/**
 * The engine's measured outcome in the run's completion contract (`finalizeRun` -> `RunSession.close`). Prefix-cache
 * hit turns and peak live-agent concurrency are the engine's measured counters; counters only the default swarm
 * produces (forks, ...) are zero for a `KovoEngine` run. The provider circuit snapshot is the run's
 * live shared circuit (`runProviderCircuitSnapshot`), never a hardcoded empty one.
 */
function projectSeamRunResult(
  runId: string,
  engine: KovoEngine,
  outcome: EngineRunOutcome,
): SeamRunResult {
  const { result, snapshot } = outcome
  const turnsUsed = Math.max(result.turnsUsed, snapshot.turnsExecuted)
  const policyDenials =
    (snapshot.brokerRefusals['BROKER_DENIED'] ?? 0) +
    (snapshot.brokerRefusals['PRINCIPAL_SCOPE_DENIED'] ?? 0)
  const measured = (name: string): number => snapshot.counters[name] ?? 0
  return {
    runId,
    forksCreated: 0,
    prefixCachePreservedCount: measured(PREFIX_CACHE_HIT_TURNS_COUNTER),
    negativeCacheHits: 0,
    raceBurstsExecuted: 0,
    autoCompiledDrafts: 0,
    policyDenials,
    toolCounts: initialToolCounts(),
    authXRaySummary: null,
    circuitBreakerSnapshot: runProviderCircuitSnapshot(runId),
    turnsExecuted: turnsUsed,
    stopReason: swarmStopReasonOf(snapshot.counters),
    notes: [`engine:${engine.id}`],
    swarm: {
      runId,
      turnsUsed,
      durableTranscriptTurns: snapshot.durableTranscriptTurns,
      transcriptInvariantOk: transcriptDurabilityOk(turnsUsed, snapshot),
      originsVisited: snapshot.originsVisited,
      originsQuarantined: snapshot.originsQuarantined,
      originsUncovered: snapshot.originsUncovered,
      peakConcurrency: measured(PEAK_CONCURRENCY_COUNTER),
    },
  }
}

/** A refused write is counted by the store and named in the report; the scan has still completed. */
function emitCompleted(
  seam: V9Option7ExecutionSeam,
  run: V9Option7RunRef,
  engine: KovoEngine,
  outcome: EngineRunOutcome,
  projected: SeamRunResult,
): void {
  const m = seam.getMetrics()
  const { result, snapshot } = outcome
  const confirmedCount = m.confirmedPersisted
  tryRecordEvent(
    seam.storage,
    run.id,
    'v9.option7.completed',
    `Kovo Swarm (${engine.id}) completed: ${confirmedCount} confirmed finding(s) across ${snapshot.originsVisited.length} origin(s).`,
    {
      engineId: engine.id,
      assets: 0,
      probes: m.probesSent,
      confirmedCount,
      confirmedFindings: result.confirmedCount,
      nonAuthzConfirmedCount: result.nonAuthzConfirmedCount,
      confirmedByOracle: result.confirmedByOracle,
      distinct2xxOps: result.distinct2xxOps,
      costUsd: m.costUsd,
      tokens: m.tokens,
      elapsedMs: m.elapsedMs,
      terminationReason: m.terminationReason,
      terminalDisposition: terminalDispositionOf(snapshot.counters),
      stopReason: stopReasonOf(snapshot.counters),
      turnsExecuted: projected.turnsExecuted,
      engineTurnsUsed: result.turnsUsed,
      repoDirResolved: true,
      brokerRefusals: snapshot.brokerRefusals,
      engineCounters: snapshot.counters,
      transcriptDurability: snapshot.transcriptDurability,
      coverage: snapshot.coverage,
      roleCost: outcome.roleCost,
      swarm: projected.swarm,
    },
  )
}

/**
 * Run `engine` (default: the production coding swarm) on the live seam: `true` when it completed
 * (`v9.option7.completed` + `seam.onComplete`), `false` when it failed (`v9.option7.failed` + `seam.onError`).
 * Resources are always closed first.
 */
export async function runCodingSwarmOnSeam(
  seam: V9Option7ExecutionSeam,
  run: V9Option7RunRef,
  engine: KovoEngine = codingSwarmEngine,
): Promise<boolean> {
  const diag: EngineFailureDiagnostics = {
    snapshot: null,
    roleCost: swarmRoleCostOf(EMPTY_SWARM_ROLE_BREAKDOWN),
  }
  try {
    const outcome = await runEngineBody(engine, seam, run, diag)
    const projected = projectSeamRunResult(run.id, engine, outcome)
    emitCompleted(seam, run, engine, outcome, projected)
    seam.onComplete?.(projected)
    return true
  } catch (err) {
    const m = seam.getMetrics()
    const message = seamFailureMessage(err)
    // Refused or not, `onError` below still settles the run.
    tryRecordEvent(
      seam.storage,
      run.id,
      'v9.option7.failed',
      `Kovo Swarm (${engine.id}) failed: ${message}`,
      {
        engineId: engine.id,
        errorName: err instanceof Error ? err.name : typeof err,
        error: message,
        settlement: swarmRunFailureSettlement(err),
        elapsedMs: m.elapsedMs,
        probes: m.probesSent,
        confirmedCount: m.confirmedPersisted,
        stopReason: diag.snapshot ? stopReasonOf(diag.snapshot.counters) : null,
        brokerRefusals: diag.snapshot?.brokerRefusals ?? {},
        engineCounters: diag.snapshot?.counters ?? {},
        transcriptDurability: diag.snapshot?.transcriptDurability ?? null,
        coverage: diag.snapshot?.coverage ?? null,
        roleCost: diag.roleCost,
      },
    )
    seam.onError?.(err)
    return false
  }
}
