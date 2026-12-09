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
 * Store's enabled model profiles; `cassette` hands the engine that same port through the cassette's record / replay
 * observer (playback cells open their Store on the replay lane's seeded `$0` data dir, so the port IS the replay).
 */
import type { KovoEngine, KovoEngineResult } from '../core/ports/kovo-scan-runtime.ts'
import { LlmBudgetExceededError } from '../core/ports/llm-errors.ts'
import { runCodingSwarmOnSeam } from '../engine/coding-swarm/index.ts'
import type { SwarmLlmPort } from '../engine/coding-swarm/worker-loop.ts'
import { seamFailureMessage } from '../engine/coding-swarm/seam-runtime-bridge.ts'
import type { V9Option7ExecutionSeam, V9Option7StorageSeam } from '../engine/index.ts'
import { BudgetExceededError } from '../runtime/llm/provider-core-errors.ts'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeamOptions,
  type InProcessPrincipalSummary,
} from './in-process-execution-seam.ts'

export type RunCellStopReason =
  | 'completed'
  | 'budget_exhausted'
  | 'timed_out'
  | 'aborted'
  | 'engine_error'

/** How the engine's LLM port is served (always the seam's provider pool; a cassette only observes / replays it). */
export type RunLlmBinding =
  | { readonly kind: 'live' }
  | {
      readonly kind: 'cassette'
      readonly mode: 'record' | 'playback'
      /** Record / replay observer over the seam's port; fails closed when no port bound (never a silent no-LLM cell). */
      readonly wrap: (llm: SwarmLlmPort | null) => SwarmLlmPort | null
    }

export interface RunCellOptions extends InProcessExecutionSeamOptions {
  readonly engine: KovoEngine
  readonly llm: RunLlmBinding
}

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
  readonly probesSent: number
  readonly confirmedPersisted: number
  /** Declared principals as bound into the seam (secret-free). */
  readonly principals: readonly InProcessPrincipalSummary[]
  /** Host counters: `run_cell.*`, `seam.browser_bound`, `seam.in_process.*` + the run graph's `SeamTrace`. */
  readonly hostCounters: Readonly<Record<string, number>>
  /** Bridge counters (`broker.*`, `kernel.*`, `coverage.*`, ...) from the run's completion / failure event. */
  readonly engineCounters: Readonly<Record<string, number>>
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

const numericRecord = (v: unknown): Record<string, number> =>
  v && typeof v === 'object'
    ? Object.fromEntries(
        Object.entries(v).filter((e): e is [string, number] => typeof e[1] === 'number'),
      )
    : {}

type CellRuntime = Parameters<KovoEngine['run']>[0] & { readonly llm?: SwarmLlmPort | null }

/** The runtime handed to the engine: the seam's own, or (cassette) the same runtime over the observed LLM port. */
function bindCellLlm(rt: CellRuntime, binding: RunLlmBinding): CellRuntime {
  switch (binding.kind) {
    case 'live':
      return rt
    case 'cassette':
      return { ...rt, llm: binding.wrap(rt.llm ?? null) }
    default:
      return assertNeverLlm(binding)
  }
}

function assertNeverLlm(binding: never): never {
  throw new Error(`unknown run-cell LLM binding: ${JSON.stringify(binding)}`)
}

/** Run one engine cell end to end; the cell's run session is always disposed before the result returns. */
export async function runCell(opts: RunCellOptions): Promise<RunCellResult> {
  const startedAt = Date.now()
  const cell = await createInProcessExecutionSeam(opts)
  let engineResult: KovoEngineResult | null = null
  let failure: { err: unknown } | null = null
  let engineCounters: Record<string, number> = {}
  const { engine } = opts
  // The engine's own result, observed without changing what `runCodingSwarmOnSeam` drives.
  const observed: KovoEngine = {
    id: engine.id,
    ...(engine.experimental !== undefined ? { experimental: engine.experimental } : {}),
    run: async (rt, cfg) => (engineResult = await engine.run(bindCellLlm(rt, opts.llm), cfg)),
  }
  const base = cell.seam
  // Tap the terminal event for the bridge's measured counters; every other storage member delegates to the run store.
  const event: V9Option7StorageSeam['event'] = (runId, kind, message, detail) => {
    if (TERMINAL_EVENTS.has(kind)) engineCounters = numericRecord(detail?.['engineCounters'])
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
  try {
    await runCodingSwarmOnSeam(seam, { id: cell.run.id }, observed)
  } finally {
    await cell.dispose()
  }
  const metrics = base.getMetrics?.()
  const err = (failure as { err: unknown } | null)?.err
  const result = engineResult as KovoEngineResult | null
  return {
    runId: cell.run.id,
    engineId: engine.id,
    stopReason: classifyStop(err, metrics?.terminationReason, opts.signal),
    error: failure ? seamFailureMessage(err) : null,
    engine: result,
    spendUsd: Math.max(metrics?.costUsd ?? 0, result?.spendUsd ?? 0),
    durationMs: Date.now() - startedAt,
    probesSent: metrics?.probesSent ?? 0,
    confirmedPersisted: metrics?.confirmedPersisted ?? 0,
    principals: cell.principals,
    hostCounters: {
      ...cell.counters(),
      'run_cell.executions': 1,
      ...(opts.llm.kind === 'cassette' ? { [`run_cell.llm_cassette_${opts.llm.mode}`]: 1 } : {}),
    },
    engineCounters,
  }
}
