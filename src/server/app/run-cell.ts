/**
 * `runCell` (Council #42 W0-04): ONE engine cell over the production spine —
 * `createInProcessExecutionSeam` -> `runCodingSwarmOnSeam` (which binds `buildCodingSwarmRuntimeFromSeam`, runs the
 * engine, closes the bridge and emits `v9.option7.completed` / `v9.option7.failed`) -> a typed `RunCellResult`.
 *
 * The stop reason is classified from typed errors (`LlmBudgetExceededError`, the provider `BudgetExceededError`) and
 * the host's attested `terminationReason` metric, never from error names or messages.
 *
 * Arena races, experiment smoke runs and hosted `Execution` share this ONE spine (Council #43 W0-05): the repo mount
 * and the `ScopedBrowser` are bound by the seam, and the LLM port is the seam's own (`RunLlmBinding`): `live` serves the
 * Store's enabled model profiles; `disabled_no_llm` runs the engine's deterministic floor only; `cassette` hands
 * the engine that same port through the cassette's record / replay observer (playback cells open their Store on the
 * replay lane's seeded `$0` data dir, so the port IS the replay).
 *
 * Runner hooks (arena / experiment-smoke parity over the ONE seam bridge runtime):
 *   - `onLiveCountersReady` hands a read-only reader of the cell's REAL live host counters (cell + bridge counters + seam
 *     metrics) once the bridge is bound; it freezes on the terminal read once the engine settles;
 *   - `surfaceOutDir` projects the secret-free `/surface/` directory through the shared projector before the engine runs;
 *   - `coverageResume` re-owes a prior `coverageSnapshot`'s non-terminal obligations on the bridge's ledger (parsed
 *     fail-closed before any run exists); every result carries the ledger's `coverageSnapshot` read at engine settle.
 */
import { parseCoverageLedgerSnapshot } from '../core/coverage/coverage-summary.ts'
import type { CoverageLedgerSnapshot } from '../core/coverage/coverage-summary.ts'
import type {
  KovoEngine,
  KovoEngineResult,
  ResumedObligationState,
  RuntimeCoverageSummary,
} from '../core/ports/kovo-scan-runtime.ts'
import { LlmBudgetExceededError } from '../core/ports/llm-errors.ts'
import { runCodingSwarmOnSeam } from '../engine/coding-swarm/index.ts'
import type { SwarmLlmPort } from '../engine/coding-swarm/worker-loop.ts'
import {
  seamFailureMessage,
  type SeamCodingSwarmRuntime,
} from '../engine/coding-swarm/seam-runtime-bridge.ts'
import type { SeamLiveCounters } from '../engine/coding-swarm/seam-kernel-port.ts'
import {
  EMPTY_SWARM_ROLE_BREAKDOWN,
  swarmRoleCostOf,
  type SwarmRoleBreakdown,
  type SwarmRoleCost,
} from '../engine/coding-swarm/types.ts'
import type { TranscriptDurability } from '../engine/live-transcript-writer.ts'
import {
  assertNever,
  resolveCodingSwarmSeamContract,
  type RunLlmBinding,
} from '../engine/coding-swarm/seam-contracts.ts'
import type { V9Option7ExecutionSeam, V9Option7StorageSeam } from '../engine/index.ts'
import { BudgetExceededError } from '../runtime/llm/provider-core-errors.ts'
import {
  getRunTokenTelemetrySummary,
  type RunTokenTelemetrySummary,
} from '../runtime/llm/token-telemetry.ts'
import {
  projectCodingSurface,
  type ProjectCodingSurfaceResult,
} from './coding-surface-projector.ts'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeam,
  type InProcessExecutionSeamOptions,
  type InProcessPrincipalSummary,
} from './in-process-execution-seam.ts'

export type RunCellStopReason =
  | 'completed'
  | 'budget_exhausted'
  | 'timed_out'
  | 'aborted'
  | 'engine_error'

/** The cell's LLM binding is one of the canonical required seam ADTs (`seam-contracts.ts`). */
export type { RunLlmBinding }

export type { RunTokenTelemetrySummary }

/** The runtime the engine receives (the seam's own, with the cell's LLM binding applied). */
export type CellRuntime = Parameters<KovoEngine['run']>[0] & { readonly llm?: SwarmLlmPort | null }

export interface RunCellOptions extends InProcessExecutionSeamOptions {
  readonly engine: KovoEngine
  readonly llm: RunLlmBinding
  /**
   * Observing decorator over the ONE runtime, applied after the LLM binding (arena role-cost / latency / tick meters);
   * it must return the same runtime contract it was given. Absent: the engine receives the bound runtime as is.
   */
  readonly observe?: (rt: CellRuntime) => CellRuntime
  /** Receives the cell's live counters reader once the bridge is bound (`[cell-tick]`, `[LIVE_CONFIRMED]`, stop). */
  readonly onLiveCountersReady?: (readCounters: () => LiveCellCounters) => void
  /** Project the secret-free `/surface/` directory here before the engine runs (white-box `accelerated`). */
  readonly surfaceOutDir?: string
  /** Prior `RunCellResult.coverageSnapshot` (untrusted JSON): its non-terminal obligations are owed again. */
  readonly coverageResume?: unknown
}

/** The cell's live host counters: `running` reads are fresh; `settled` is the terminal read at engine settle. */
export interface LiveCellCounters {
  readonly phase: 'running' | 'settled'
  /** `seam.in_process.*` + the run graph's `SeamTrace` (as `RunCellResult.hostCounters` before the `run_cell.*` keys). */
  readonly host: Readonly<Record<string, number>>
  /** The bridge's live counters (`kernel.prove_calls`, `kernel.confirmed`, `kernel.rejected.*`, `llm.*`, ...). */
  readonly engine: SeamLiveCounters
  /** The seam's live run metrics (probes, persisted confirmations, cost, tokens); `unavailable` never reads as `0`. */
  readonly metrics: RunCellTerminalMetrics
}

/** The cell's `/surface/` projection: projected under `surfaceOutDir`, or not requested by the caller. */
export type RunCellSurface =
  | { readonly kind: 'projected'; readonly projection: ProjectCodingSurfaceResult }
  | { readonly kind: 'not_requested' }

export interface RunCellResult {
  readonly runId: string
  readonly engineId: string
  readonly stopReason: RunCellStopReason
  /** Bounded, secret-free failure message (`seamFailureMessage`); `null` when the engine completed. */
  readonly error: string | null
  /** The engine's own result; `null` when it threw. */
  readonly engine: KovoEngineResult | null
  readonly spendUsd: number
  readonly durationMs: number
  /** The seam's terminal metrics snapshotted BEFORE disposal; `unavailable` never reads as a clean `0`. */
  readonly terminalMetrics: RunCellTerminalMetrics
  /** Declared principals as bound into the seam (secret-free). */
  readonly principals: readonly InProcessPrincipalSummary[]
  /**
   * Host counters: `run_cell.*`, `cell.metrics_measured` / `cell.metrics_unavailable`, `seam.browser_bound`,
   * `seam.in_process.*` + the run graph's `SeamTrace`.
   */
  readonly hostCounters: Readonly<Record<string, number>>
  /** Bridge counters (`broker.*`, `kernel.*`, `coverage.*`, ...) from the run's completion / failure event. */
  readonly engineCounters: Readonly<Record<string, number>>
  /** The run's provider token / cache / back-pressure / response-signal summary, read before the cell disposed it. */
  readonly tokenTelemetry: RunTokenTelemetrySummary
  /**
   * The host earned-completion ledger's summary, read the moment the engine settled (before the bridge disposes the
   * ledger); `null` when the engine never ran or the bound runtime carries no coverage ledger.
   */
  readonly coverageSummary: RuntimeCoverageSummary | null
  /**
   * The run's terminal engine report (measured per-role LLM cost, broker refusals, durable transcript), decoded from
   * its ONE `v9.option7.completed` / `v9.option7.failed` event; `unavailable` (with the reason) never reads as zero.
   */
  readonly terminal: RunCellTerminalReport
  readonly surface: RunCellSurface
  /**
   * The bridge ledger's versioned snapshot read at engine settle (pass back as `coverageResume`); `null` when the engine
   * never ran.
   */
  readonly coverageSnapshot: CoverageLedgerSnapshot | null
}

/** Where the seam's durable transcript lives (`<directory>/agent-sessions/<sessionId>.sqlite`) and what committed. */
export type RunCellTranscript =
  | {
      readonly kind: 'durable'
      readonly directory: string
      readonly sessionId: string
      readonly durability: TranscriptDurability
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

export type RunCellTerminalReport =
  | {
      readonly kind: 'reported'
      readonly outcome: 'completed' | 'failed'
      /** Coordinator vs worker LLM cost measured by `runCodingSwarmOnSeam`'s role meter on the production port. */
      readonly roleCost: SwarmRoleCost
      /** Broker refusals by code (`BROKER_DENIED`, connection refusals, ...) the bridge counted for the run. */
      readonly brokerRefusals: Readonly<Record<string, number>>
      readonly transcript: RunCellTranscript
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** The seam's terminal run metrics: measured before the cell disposed them, or explicitly unavailable (never `0`). */
export type RunCellTerminalMetrics =
  | {
      readonly kind: 'measured'
      readonly probesSent: number
      readonly confirmedPersisted: number
      readonly costUsd: number
      readonly tokens: number
      readonly elapsedMs: number
      readonly terminationReason: string
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Snapshot the seam's metrics now (call before `cell.dispose()`); a missing port or a throwing read is `unavailable`. */
export function snapshotTerminalMetrics(
  seam: Pick<V9Option7ExecutionSeam, 'getMetrics'>,
): RunCellTerminalMetrics {
  if (seam.getMetrics === undefined)
    return { kind: 'unavailable', reason: 'seam exposes no getMetrics port' }
  let m: ReturnType<NonNullable<V9Option7ExecutionSeam['getMetrics']>>
  try {
    m = seam.getMetrics()
  } catch (err) {
    return { kind: 'unavailable', reason: `getMetrics failed: ${seamFailureMessage(err)}` }
  }
  const { probesSent, confirmedPersisted, costUsd, tokens, elapsedMs, terminationReason } = m
  return {
    kind: 'measured',
    probesSent,
    confirmedPersisted,
    costUsd,
    tokens,
    elapsedMs,
    terminationReason,
  }
}

const TERMINAL_EVENTS: ReadonlySet<string> = new Set(['v9.option7.completed', 'v9.option7.failed'])

/** Typed classification: budget errors by class, then the host's attested termination metric. */
function classifyStop(
  err: unknown,
  terminationReason: string | undefined,
  signal: AbortSignal,
): RunCellStopReason {
  if (err instanceof LlmBudgetExceededError || err instanceof BudgetExceededError)
    return 'budget_exhausted'
  if (
    terminationReason === 'budget_exhausted' ||
    terminationReason === 'timed_out' ||
    terminationReason === 'aborted'
  )
    return terminationReason
  if (signal.aborted) return 'aborted'
  return err === undefined ? 'completed' : 'engine_error'
}

const isFiniteNumber = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)

const numericRecord = (v: unknown): Record<string, number> =>
  v && typeof v === 'object'
    ? Object.fromEntries(
        Object.entries(v).filter((e): e is [string, number] => typeof e[1] === 'number'),
      )
    : {}

/** A role breakdown with every canonical field a finite number (headline shares derive via `swarmRoleCostOf`). */
function decodeRoleBreakdown(v: unknown): SwarmRoleBreakdown | null {
  if (!v || typeof v !== 'object') return null
  const rec = v as Record<string, unknown>
  const out: Record<string, number> = {}
  for (const key of Object.keys(EMPTY_SWARM_ROLE_BREAKDOWN)) {
    const n = rec[key]
    if (!isFiniteNumber(n)) return null
    out[key] = n
  }
  return { ...EMPTY_SWARM_ROLE_BREAKDOWN, ...out }
}

function decodeDurability(v: unknown): TranscriptDurability | null {
  if (!v || typeof v !== 'object') return null
  const { recorded, committed, dropped, error } = v as Record<string, unknown>
  if (!isFiniteNumber(recorded) || !isFiniteNumber(committed) || !isFiniteNumber(dropped))
    return null
  if (error !== null && typeof error !== 'string') return null
  return { recorded, committed, dropped, error }
}

function cellTranscript(
  port: V9Option7ExecutionSeam['transcript'],
  durability: unknown,
): RunCellTranscript {
  if (!port) return { kind: 'unavailable', reason: 'seam_transcript_unbound' }
  const decoded = decodeDurability(durability)
  if (!decoded)
    return {
      kind: 'unavailable',
      reason:
        durability === null ? 'transcript_writer_never_opened' : 'transcript_durability_malformed',
    }
  return {
    kind: 'durable',
    directory: port.directory,
    sessionId: port.sessionId,
    durability: decoded,
  }
}

/** Decode the terminal event's typed engine report; a malformed member fails closed to `unavailable`. */
function terminalReport(
  kind: string,
  detail: Readonly<Record<string, unknown>> | undefined,
  transcriptPort: V9Option7ExecutionSeam['transcript'],
): RunCellTerminalReport {
  const outcome = kind === 'v9.option7.completed' ? 'completed' : 'failed'
  const roleCost = detail?.['roleCost']
  const breakdown =
    roleCost && typeof roleCost === 'object'
      ? decodeRoleBreakdown((roleCost as Record<string, unknown>)['roleBreakdown'])
      : null
  if (!breakdown) return { kind: 'unavailable', reason: `${outcome}_role_cost_malformed` }
  return {
    kind: 'reported',
    outcome,
    roleCost: swarmRoleCostOf(breakdown),
    brokerRefusals: numericRecord(detail?.['brokerRefusals']),
    transcript: cellTranscript(transcriptPort, detail?.['transcriptDurability'] ?? null),
  }
}

/** The runtime handed to the engine: the seam's own, or (cassette) the same runtime over the observed LLM port. */
function bindCellLlm(rt: CellRuntime, binding: RunLlmBinding): CellRuntime {
  switch (binding.kind) {
    case 'live':
      return rt
    case 'cassette':
      return { ...rt, llm: binding.wrap(rt.llm ?? null) }
    case 'disabled_no_llm':
      return { ...rt, llm: null }
    default:
      return assertNever(binding, 'RunLlmBinding')
  }
}

/** The runtime `runCodingSwarmOnSeam` hands the engine: always the seam bridge's (fail closed otherwise). */
type SeamCellRuntime = CellRuntime &
  Pick<SeamCodingSwarmRuntime, 'kernel' | 'coverage' | 'seedCoverageFromProjection'>

function seamRuntimeOf(rt: CellRuntime): SeamCellRuntime {
  const { kernel, coverage, seedCoverageFromProjection } = rt as Partial<SeamCellRuntime>
  if (
    typeof kernel?.liveCounters !== 'function' ||
    typeof coverage?.exportSnapshot !== 'function' ||
    typeof seedCoverageFromProjection !== 'function'
  )
    throw new Error('runCell: the engine runtime is not the seam bridge runtime')
  return rt as SeamCellRuntime
}

/** Non-terminal ledger outcomes a resumed cell owes again (`seam-coverage-frontier.ts` resume parity). */
const RESUMABLE_OUTCOMES: ReadonlySet<string> = new Set<ResumedObligationState['outcome']>([
  'open',
  'transient_error',
  'blocked_missing_prereq',
])
const isResumable = (o: string): o is ResumedObligationState['outcome'] => RESUMABLE_OUTCOMES.has(o)

/** Re-owe a parsed snapshot's non-terminal obligations (prior outcome + attempts) on the bridge ledger. */
function resumeCellCoverage(
  coverage: SeamCellRuntime['coverage'],
  snapshot: CoverageLedgerSnapshot,
): number {
  let resumed = 0
  for (const o of snapshot.obligations) {
    if (!isResumable(o.outcome)) continue
    const { origin, method, pathTemplate, actorRole, oracleFamily, paramOrBodyShapeHash } = o
    const signature = {
      origin,
      method,
      pathTemplate,
      actorRole,
      oracleFamily,
      paramOrBodyShapeHash,
    }
    coverage.register(signature, o.tier, { outcome: o.outcome, attempts: o.attempts })
    resumed += 1
  }
  return resumed
}

/** Project `/surface/` through the shared projector over the cell's live vault, role denials and repo mount. */
function projectCellSurface(
  outDir: string,
  opts: RunCellOptions,
  cell: InProcessExecutionSeam,
  rt: CellRuntime,
): Promise<ProjectCodingSurfaceResult> {
  const repo = resolveCodingSwarmSeamContract(cell.seam, opts.target).repo
  const repoDir = repo.kind === 'mounted' ? repo.repoRoot : null
  return projectCodingSurface({
    outDir,
    targetUrl: opts.target,
    allowedOrigins: [new URL(opts.target).origin],
    // Credential values only redact projected strings; they are never written.
    personas: opts.personas.map(p => ({
      name: p.id,
      tenant: p.tenantId,
      role: p.role,
      headers: { credential: p.secret, ...p.extraHeaders },
    })),
    repoDir,
    mode: repoDir !== null ? 'accelerated' : 'minimal',
    capturedWireTemplates: rt.vault.listTemplates(),
    readRoleDenials: () => rt.surface.read()?.roleDenials ?? [],
  })
}

const surfaceCounters = (surface: RunCellSurface): Record<string, number> =>
  surface.kind === 'projected'
    ? {
        'surface.projected': 1,
        'surface.templates_projected': surface.projection.templatesProjected,
        'surface.role_denial_pairs': surface.projection.roleDenialPairs,
      }
    : {}

/** Run one engine cell end to end; the cell's run session is always disposed before the result returns. */
export async function runCell(opts: RunCellOptions): Promise<RunCellResult> {
  const startedAt = Date.now()
  // Parsed before any run exists: a malformed resume snapshot fails the cell fast (never a silently fresh ledger).
  const resume =
    opts.coverageResume === undefined ? null : parseCoverageLedgerSnapshot(opts.coverageResume)
  const cell = await createInProcessExecutionSeam(opts)
  let engineResult: KovoEngineResult | null = null
  let failure: { err: unknown } | null = null
  let engineCounters: Record<string, number> = {}
  let coverageSummary: RuntimeCoverageSummary | null = null
  let coverageSnapshot: CoverageLedgerSnapshot | null = null
  let coverageResumed = 0
  let surface: RunCellSurface = { kind: 'not_requested' }
  let terminal: RunCellTerminalReport = {
    kind: 'unavailable',
    reason: 'terminal_event_not_emitted',
  }
  const { engine } = opts
  // The engine's own result, observed without changing what `runCodingSwarmOnSeam` drives.
  const observed: KovoEngine = {
    id: engine.id,
    ...(engine.experimental !== undefined ? { experimental: engine.experimental } : {}),
    run: async (rt, cfg) => {
      const seamRt = seamRuntimeOf(rt)
      let settled: LiveCellCounters | null = null
      const read = (phase: LiveCellCounters['phase']): LiveCellCounters => ({
        phase,
        host: cell.counters(),
        engine: seamRt.kernel.liveCounters(),
        metrics: snapshotTerminalMetrics(base),
      })
      if (resume) coverageResumed = resumeCellCoverage(seamRt.coverage, resume)
      opts.onLiveCountersReady?.(() => settled ?? read('running'))
      if (opts.surfaceOutDir !== undefined) {
        // Adapter parity (`projectSurface`): the projected static layers + wire templates seed the coverage ledger.
        const projection = seamRt.seedCoverageFromProjection(
          await projectCellSurface(opts.surfaceOutDir, opts, cell, rt),
        )
        surface = { kind: 'projected', projection }
      }
      const bound = bindCellLlm(rt, opts.llm)
      try {
        return (engineResult = await engine.run(opts.observe ? opts.observe(bound) : bound, cfg))
      } finally {
        // `runCodingSwarmOnSeam` closes the bridge (disposing the ledger) right after this returns: read it now.
        coverageSummary = rt.getCoverageSummary?.() ?? null
        coverageSnapshot = seamRt.coverage.exportSnapshot()
        settled = read('settled')
      }
    },
  }
  const base = cell.seam
  // Tap the terminal event for the bridge's measured counters; every other storage member delegates to the run store.
  const event: V9Option7StorageSeam['event'] = (runId, kind, message, detail) => {
    if (TERMINAL_EVENTS.has(kind)) {
      engineCounters = numericRecord(detail?.['engineCounters'])
      terminal = terminalReport(kind, detail, base.transcript)
    }
    return base.storage.event(runId, kind, message, detail)
  }
  const storage = Object.create(base.storage, { event: { value: event } }) as V9Option7StorageSeam
  const seam: V9Option7ExecutionSeam = {
    ...base,
    storage,
    onError: err => {
      failure = { err }
      base.onError?.(err)
    },
  }
  let tokenTelemetry: RunTokenTelemetrySummary
  let terminalMetrics: RunCellTerminalMetrics
  try {
    await runCodingSwarmOnSeam(seam, { id: cell.run.id }, observed)
  } finally {
    // Run-scoped telemetry and metrics are purged by the session's disposers: read them first.
    tokenTelemetry = getRunTokenTelemetrySummary(cell.run.id)
    terminalMetrics = snapshotTerminalMetrics(base)
    await cell.dispose()
  }
  const measured = terminalMetrics.kind === 'measured' ? terminalMetrics : null
  const err = (failure as { err: unknown } | null)?.err
  const result = engineResult as KovoEngineResult | null
  return {
    runId: cell.run.id,
    engineId: engine.id,
    stopReason: classifyStop(err, measured?.terminationReason, opts.signal),
    error: failure ? seamFailureMessage(err) : null,
    engine: result,
    spendUsd: Math.max(measured?.costUsd ?? 0, result?.spendUsd ?? 0),
    durationMs: Date.now() - startedAt,
    terminalMetrics,
    principals: cell.principals,
    hostCounters: {
      ...cell.counters(),
      'run_cell.executions': 1,
      [`cell.metrics_${terminalMetrics.kind}`]: 1,
      [`run_cell.terminal_${terminal.kind}`]: 1,
      ...(opts.llm.kind === 'cassette' ? { [`run_cell.llm_cassette_${opts.llm.mode}`]: 1 } : {}),
      ...(resume ? { 'run_cell.coverage_resumed': coverageResumed } : {}),
      ...surfaceCounters(surface),
    },
    engineCounters,
    tokenTelemetry,
    coverageSummary: coverageSummary as RuntimeCoverageSummary | null,
    terminal,
    surface,
    coverageSnapshot: coverageSnapshot as CoverageLedgerSnapshot | null,
  }
}
