/**
 * How an in-process `scripts/arena-race.ts` cell ends: stranded-await settlement plus the graceful stop, so neither a
 * drained event loop nor an external `timeout` / `SIGTERM` costs a cell its `--out` JSON
 * (canary-20261208T232453-tl1 lost all six cells to `rc=124` + `no cell JSON`).
 *
 *   - `settleOrStrand` / `runCellTeardown`: an await whose promise can no longer settle fails with
 *     `ArenaCellStrandedError` on `beforeExit` instead of Node's `exit=13`; teardown runs every step regardless.
 *   - `--timeout-sec <n>`: a per-cell wall-clock deadline. When it fires the cell stops
 *     with `stopReason: 'wall_clock'` (a clock stop, never `PREMATURE_NON_BUDGET_STOP`).
 *   - `SIGTERM` / `SIGINT` (`process.once`; a second signal keeps Node's default kill): the running cell stops with
 *     `stopReason: 'signal'` and no further cell starts.
 *
 * The cell's deadline and abort signal are threaded into `engine.run` (`ArenaCellStop.engineStop`) so adaptive lane
 * ramping and the workers' `[host progress]` line see the real wall clock, and the engine aborts its lanes on a stop.
 * The stop is still enforced host-side: the engine run is raced against the cell signal; on a stop the cell result is read from the HOST runtime (counters, metered spend, elapsed time, the
 * coverage summary via `hostCellStop`), never engine self-report, and the normal cell teardown then disposes the
 * runtime so the engine's in-flight calls fail fast. On a stop the engine first gets the registered physical flush grace
 * (`SWARM_DRAIN_FLUSH_GRACE_MS`) to run its own `finally` (attested `coding_swarm.stop.<reason>`, `workersSpawned`)
 * before the host counters are read; only a run that misses the grace is abandoned and tracked (its late settlement is
 * logged, never an unhandled rejection) and `exitAfterArenaStop` force-exits only while one is still pending — after
 * the result document has been written synchronously.
 *
 * Checkpoint + merge: every cell carries its own `role` (`app` | `twin`), so `--out` docs are self-scoring and
 * `arena-race merge --out <merged.json> <race.json>...` folds per-process races into one scorecard.
 */
import { readFileSync } from 'node:fs'
import type { LiveCellCounters } from '../../src/server/app/run-cell.ts'
import type { CoverageSummary } from '../../src/server/core/coverage/coverage-summary.ts'
import type {
  KovoEngineResult,
  KovoScanRuntime,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { SWARM_DRAIN_FLUSH_GRACE_MS } from '../../src/server/core/budgets/run-safety-budgets-swarm.ts'
import {
  innerDeadlineCeilingMs,
  type RunHardStop,
} from '../../src/server/engine/provider-stall-credit.ts'
import { ArenaUsageError } from './arena-cell-runtime.ts'
import { hostCellStop, type CellHostStop } from './arena-host-coverage.ts'
import {
  arenaExitCode,
  buildScoreRows,
  evaluateArenaFairness,
  formatArenaScorecard,
  type ArenaCellOutcome,
} from './arena-scoring.ts'
import { atomicWriteJsonSync } from './atomic-json.mts'

export interface ArenaCellError {
  readonly engineId: string
  readonly target: string
  readonly error: string
}

/** Outcome of one engine's First-Contact Liveness preflight on the first app. */
export interface SmokePreflightRecord {
  readonly engineId: string
  readonly target: string
  readonly ok: boolean
  readonly failedChecks: readonly string[]
  readonly errors: readonly string[]
}

/** Checkpoint after each cell so completed cell summaries survive a later abort. */
export function checkpointArenaRace(
  path: string | null,
  snapshot: {
    readonly complete: boolean
    readonly results: readonly ArenaCellOutcome[]
    readonly errors: readonly ArenaCellError[]
    readonly smokePreflight: readonly SmokePreflightRecord[]
  },
) {
  const rows = buildScoreRows(snapshot.results)
  const fairness = evaluateArenaFairness(snapshot.results)
  if (path) atomicWriteJsonSync(path, { schema: ARENA_RESULT_SCHEMA, ...snapshot, rows, fairness })
  return { rows, fairness }
}

const ARENA_RESULT_SCHEMA = 'kovo-arena-result/v1'
const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** One `--out` race doc as a merge input: every cell must carry its own `role` (legacy role-less docs fail closed). */
function readRaceDoc(path: string) {
  let doc: unknown
  try {
    doc = JSON.parse(readFileSync(path, 'utf8'))
  } catch (err) {
    throw new ArenaUsageError(`merge: cannot read ${path} (${(err as Error).message})`)
  }
  const bad = (why: string) => new ArenaUsageError(`merge: ${path} ${why}`)
  if (!isObj(doc) || doc.schema !== ARENA_RESULT_SCHEMA) throw bad(`is not ${ARENA_RESULT_SCHEMA}`)
  const { results, errors, smokePreflight } = doc
  if (!Array.isArray(results) || !Array.isArray(errors) || !Array.isArray(smokePreflight))
    throw bad('lacks results / errors / smokePreflight arrays')
  for (const r of results)
    if (
      !isObj(r) ||
      typeof r.engineId !== 'string' ||
      typeof r.target !== 'string' ||
      (r.role !== 'app' && r.role !== 'twin') ||
      typeof r.confirmedCount !== 'number'
    )
      throw bad('has a cell without engineId / target / role / confirmedCount')
  return {
    complete: doc.complete === true,
    results: results as ArenaCellOutcome[],
    errors: errors as ArenaCellError[],
    smokePreflight: smokePreflight as SmokePreflightRecord[],
  }
}

/**
 * Fold per-process race docs (e.g. one per cluster node / cell) into one race snapshot. Fails closed on a cell raced
 * twice or a target scored under two roles; `complete` only when every input is complete.
 */
function mergeArenaRaceDocs(paths: readonly string[]) {
  const docs = paths.map(readRaceDoc)
  const results = docs.flatMap(d => d.results)
  const cells = new Set<string>()
  const roles = new Map<string, string>()
  for (const r of results) {
    const id = `${r.engineId}@${r.target}`
    if (cells.has(id)) throw new ArenaUsageError(`merge: cell ${id} appears in more than one input`)
    cells.add(id)
    if ((roles.get(r.target) ?? r.role) !== r.role)
      throw new ArenaUsageError(`merge: target ${r.target} is scored as both app and twin`)
    roles.set(r.target, r.role)
  }
  return {
    complete: docs.every(d => d.complete),
    results,
    errors: docs.flatMap(d => d.errors),
    smokePreflight: docs.flatMap(d => d.smokePreflight),
  }
}

/** `arena-race merge --out <merged.json> <race.json>...`: merged scorecard + exit code (1 when any input is partial). */
export function runArenaMerge(argv: readonly string[]): number {
  const inputs: string[] = []
  let out: string | null = null
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!
    if (a === '--out') {
      out = argv[++i] ?? null
      if (out === null || out.startsWith('--'))
        throw new ArenaUsageError('merge: --out needs a value')
    } else if (a.startsWith('--')) throw new ArenaUsageError(`merge: unknown argument ${a}`)
    else inputs.push(a)
  }
  if (out === null || inputs.length === 0)
    throw new ArenaUsageError('usage: arena-race merge --out <merged.json> <race.json>...')
  const merged = mergeArenaRaceDocs(inputs)
  const { rows, fairness } = checkpointArenaRace(out, merged)
  console.log(formatArenaScorecard(rows, fairness, !merged.complete))
  return merged.complete ? arenaExitCode(rows, fairness) : 1
}

/** An arena await whose promise can no longer settle: the event loop drained while it was still pending. */
export class ArenaCellStrandedError extends Error {}

const strandedWaiters = new Set<() => void>()
function failStrandedWaiters(): void {
  for (const strand of [...strandedWaiters]) strand()
  // One more loop turn: Node re-emits `beforeExit` only if the loop had work, so follow-on awaits (teardown of the
  // stranded cell) that strand again are still caught on the next drain instead of exiting 13.
  setImmediate(() => {})
}

/**
 * Await `work`, but if the event loop drains while it is still pending (`beforeExit` — the exact condition under
 * which Node would exit 13 on the top-level await) reject with `ArenaCellStrandedError` so the race tears the cell
 * down, records it, and keeps going. The `beforeExit` listener lives only while a guarded await is pending.
 */
export function settleOrStrand<T>(work: Promise<T>, label: string): Promise<T> {
  return new Promise<T>((resolvePromise, rejectPromise) => {
    const release = (): void => {
      strandedWaiters.delete(strand)
      if (strandedWaiters.size === 0) process.off('beforeExit', failStrandedWaiters)
    }
    const strand = (): void => {
      release()
      rejectPromise(
        new ArenaCellStrandedError(`${label}: stranded (event loop drained before it settled)`),
      )
    }
    if (strandedWaiters.size === 0) process.on('beforeExit', failStrandedWaiters)
    strandedWaiters.add(strand)
    work.then(
      value => {
        release()
        resolvePromise(value)
      },
      (err: unknown) => {
        release()
        rejectPromise(err)
      },
    )
  })
}

/** Run every teardown step even if earlier ones throw or strand; returns their errors (never throws). */
export async function runCellTeardown(
  cellId: string,
  steps: ReadonlyArray<readonly [string, () => unknown]>,
): Promise<string[]> {
  const errors: string[] = []
  for (const [name, step] of steps) {
    try {
      await settleOrStrand(Promise.resolve().then(step), `${cellId} teardown ${name}`)
    } catch (err) {
      const msg = `${name}: ${err instanceof Error ? err.message : String(err)}`
      console.error(`${cellId}: teardown failed (${msg})`)
      errors.push(msg)
    }
  }
  return errors
}

export type ArenaStopReason = 'wall_clock' | 'signal'

const STOP_SIGNALS = ['SIGTERM', 'SIGINT'] as const
const TIMEOUT_FLAG = '--timeout-sec'
const REJECTED_PREFIX = 'kernel.rejected.'

/** Host runtime surface a stopped cell is read from (the in-process `runCell` seam runtime). */
export interface ArenaStopRuntime extends Pick<KovoScanRuntime, 'broker' | 'kernel'> {
  readonly allowedOrigins: readonly string[]
  counters(): Readonly<Record<string, number>>
  /** The seam's live run metrics: `confirmedPersisted` counts distinct FindingSink-created confirmed findings. */
  runMetrics(): LiveCellCounters['metrics']
  readonly telemetry: { spendUsd(): number; elapsedSec(): number }
  getCoverageSummary?: (() => CoverageSummary) | undefined
}

/** Observe the engine's completed broker sends and explore exchanges on their way back from the host. */
function observeCellExchanges(rt: ArenaStopRuntime) {
  // The hosted runtime always puts the cell's primary origin first.
  const [origin] = rt.allowedOrigins
  const okOps = new Set<string>()
  let sends = 0
  let sends2xx = 0
  let disposed = false
  const record = (method: string, path: string, status: number) => {
    if (disposed) return
    sends += 1
    if (status < 200 || status >= 300) return
    sends2xx += 1
    const url = URL.parse(path, origin)
    if (!url) return // Same as the worker ledger: count the status even when the operation cannot be keyed.
    const where = url.origin === origin ? '' : url.origin
    okOps.add(`${method.toUpperCase()} ${where}${url.pathname}`)
  }
  // arena-race's engine broker forwards to this same port. Surface projection and proof rounds use the
  // runtime's internal sender, so their traffic does not inflate the engine metrics.
  const { broker, kernel } = rt
  const { send } = broker
  const { runExploreScript } = kernel
  broker.send = async (persona, req) => {
    const res = await send.call(broker, persona, req)
    record(req.method, req.url, res.status)
    return res
  }
  if (runExploreScript) {
    kernel.runExploreScript = async input => {
      const outcome = await runExploreScript.call(kernel, input)
      for (const ex of outcome.exchanges) record(ex.method, ex.path, ex.status)
      return outcome
    }
  }
  return {
    summary: () => ({ distinct2xxOps: okOps.size, twoXxRate: sends > 0 ? sends2xx / sends : 0 }),
    dispose() {
      disposed = true
      broker.send = send
      if (runExploreScript) kernel.runExploreScript = runExploreScript
      okOps.clear()
    },
  }
}

/** Rejected prove attempts by host reason code (`kernel.rejected.<reasonCode>` counters), most frequent first. */
function topRejectedAttempts(
  counters: Readonly<Record<string, number>>,
): Array<{ readonly reasonCode: string; readonly count: number }> {
  return Object.entries(counters)
    .filter(([k, n]) => k.startsWith(REJECTED_PREFIX) && n > 0)
    .map(([k, count]) => ({ reasonCode: k.slice(REJECTED_PREFIX.length), count }))
    .sort((a, b) => b.count - a.count || a.reasonCode.localeCompare(b.reasonCode))
}

/**
 * The ONE confirmation basis every in-process arena cell (completed or stopped) scores: the run's distinct persisted
 * confirmed findings (the seam's FindingSink-backed `confirmedPersisted`; a repeat proof the sink merges into an
 * existing finding is not a new one), never the engine's self-reported count or the `kernel.confirmed` prove-event
 * counter. Unreadable metrics fail the cell closed (no credit; a twin cell is a failed twin, never a clean 0). The
 * per-oracle split has no persisted basis, so it is zeroed and marked `confirmationBasis` (unscored NON_AUTHZ).
 */
export function persistedCellConfirmations(
  metrics: LiveCellCounters['metrics'],
  cell: {
    readonly engineId: string
    readonly target: string
    readonly phase: 'completed' | 'stopped'
  },
): Pick<KovoEngineResult, 'confirmedCount' | 'nonAuthzConfirmedCount' | 'confirmedByOracle'> & {
  readonly confirmationBasis: 'persisted_findings'
} {
  if (metrics.kind !== 'measured')
    throw new Error(
      `${cell.engineId}@${cell.target}: ${cell.phase} cell confirmed findings unknown (${metrics.reason}); not credited`,
    )
  return {
    confirmedCount: metrics.confirmedPersisted,
    nonAuthzConfirmedCount: 0,
    confirmedByOracle: {},
    confirmationBasis: 'persisted_findings',
  }
}

/** Host-attested partial result of a stopped cell, from host counters, completed exchanges and the spend meter. */
function stoppedCellResult(
  rt: ArenaStopRuntime,
  counters: Readonly<Record<string, number>>,
  step: { readonly engineId: string; readonly target: string },
  http: Pick<KovoEngineResult, 'distinct2xxOps' | 'twoXxRate'>,
): KovoEngineResult & {
  readonly partialResult: true
  readonly confirmationBasis: 'persisted_findings'
} {
  return {
    engineId: step.engineId,
    target: step.target,
    ...persistedCellConfirmations(rt.runMetrics(), { ...step, phase: 'stopped' }),
    ...http,
    turnsUsed: counters['llm.calls'] ?? 0,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
    partialResult: true,
  }
}

/** Engine runs abandoned by a stop that have not settled yet (each removes itself once it settles). */
const abandoned = new Set<Promise<unknown>>()

/** How an aborted engine run unwound inside the registered flush grace (`SWARM_DRAIN_FLUSH_GRACE_MS`). */
type EngineUnwind = 'settled' | 'flush_grace_expired'

/**
 * Await `work` unless `signal` aborts first. On abort the engine's own unwind (its `finally`: the
 * `coding_swarm.stop.<reason>` counter, `workersSpawned`, the transcript flush) gets up to the registered physical
 * `SWARM_DRAIN_FLUSH_GRACE_MS` to settle BEFORE `onStop()` reads the host counters, so the stopped cell never loses its attested stop
 * reason. Only a run that misses the grace is abandoned (logged, tracked until it settles; never an unhandled
 * rejection) and the cell hard-returns its host-attested partial result.
 */
export function raceCellStop<T>(
  work: Promise<T>,
  signal: AbortSignal,
  label: string,
  onStop: () => T,
): Promise<T> {
  return new Promise<T>((resolvePromise, rejectPromise) => {
    let settled = false
    const settle = (fn: () => void): void => {
      if (settled) return
      settled = true
      signal.removeEventListener('abort', onAbort)
      fn()
    }
    const finishStop = (): void => {
      try {
        resolvePromise(onStop())
      } catch (err) {
        rejectPromise(err)
      }
    }
    function onAbort(): void {
      settle(() => {
        let graceTimer: ReturnType<typeof setTimeout> | null = null
        const unwound = work.then(
          () => 'settled' as const,
          (err: unknown) => {
            console.error(
              `${label}: engine unwound with an error after the stop (${err instanceof Error ? err.message : String(err)})`,
            )
            return 'settled' as const
          },
        )
        // Ref'd and bounded: a stopped cell waits at most the registered grace, never on a wedged engine forever.
        const grace = new Promise<EngineUnwind>(res => {
          graceTimer = setTimeout(() => res('flush_grace_expired'), SWARM_DRAIN_FLUSH_GRACE_MS)
        })
        void Promise.race([unwound, grace]).then(unwind => {
          if (graceTimer !== null) clearTimeout(graceTimer)
          if (unwind === 'flush_grace_expired') {
            console.error(
              `${label}: engine did not unwind within the ${SWARM_DRAIN_FLUSH_GRACE_MS}ms flush grace (partial result, run abandoned)`,
            )
            const tracked = unwound.then(() =>
              console.error(`${label}: engine settled after the stop (result discarded)`),
            )
            abandoned.add(tracked)
            void tracked.finally(() => abandoned.delete(tracked))
          }
          finishStop()
        })
      })
    }
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    work.then(
      value => settle(() => resolvePromise(value)),
      (err: unknown) => settle(() => rejectPromise(err)),
    )
  })
}

/**
 * An armed cell's engine-config deadline, read LIVE on every access: the engine's own (stall-credited, clamp-inner)
 * deadline, never later than the cell's wall-clock stop minus the run's wrap reserve. The engine's `RunStopGate` then
 * trips `deadline` and drains inside the reserve before the cell timer aborts the run as `upstream_aborted`.
 */
export function cellEngineDeadlineMs(
  cellHardStop: RunHardStop,
  engineDeadlineMs: number | undefined,
): number {
  const ceilingMs = innerDeadlineCeilingMs(cellHardStop)
  return engineDeadlineMs === undefined ? ceilingMs : Math.min(ceilingMs, engineDeadlineMs)
}

/** Per-cell stop: aborted by the cell's wall-clock deadline or by a race-level signal. */
export interface ArenaCellStop {
  /** `KovoEngineConfig` stop fields: the cell abort signal and its absolute deadline (epoch ms, when armed). */
  readonly engineStop: { readonly signal: AbortSignal; readonly deadlineMs?: number }
  /** The engine run, or — once the cell stops — its host-attested partial result. */
  run(work: Promise<KovoEngineResult>): Promise<KovoEngineResult>
  /** `hostCellStop`, with the attested `wall_clock` / `signal` reason and rejection tuples once a stop fired. */
  hostStop(
    counters: Readonly<Record<string, number>>,
    budgetUsd: number,
  ): CellHostStop & { readonly topRejectedAttempts?: ReturnType<typeof topRejectedAttempts> }
  dispose(): void
}

/** Race-level stop owner: one per `main()` run; `dispose()` removes the signal handlers. */
export interface ArenaRaceStop {
  /** Strip `--timeout-sec <n>` (arms the per-cell deadline); returns the rest of argv. */
  parseArgs(argv: readonly string[]): string[]
  /** `true` once SIGTERM / SIGINT reached the race: no further cell starts. */
  interrupted(): boolean
  /** The operator's per-cell wall clock (`--timeout-sec`, ms); `null` when unarmed (the run budget resolver decides). */
  cellTimeoutMs(): number | null
  cell(
    rt: ArenaStopRuntime,
    step: { readonly engineId: string; readonly target: string },
  ): ArenaCellStop
  dispose(): void
}

interface StopProcess {
  once(event: (typeof STOP_SIGNALS)[number], listener: () => void): unknown
  off(event: (typeof STOP_SIGNALS)[number], listener: () => void): unknown
}

const UNARMED_PROCESS: StopProcess = { once: () => undefined, off: () => undefined }

/** Arm SIGTERM / SIGINT for this race (`proc`); each `cell()` adds its own wall-clock deadline. */
export function createArenaRaceStop(proc: StopProcess = process): ArenaRaceStop {
  const race = new AbortController()
  let timeoutSec: number | null = null
  const onSignal = (): void => {
    console.error(
      '[arena-race] stop signal received: stopping the running cell (stopReason=signal)',
    )
    race.abort('signal')
  }
  for (const s of STOP_SIGNALS) proc.once(s, onSignal)
  return {
    parseArgs(argv) {
      const rest: string[] = []
      for (let i = 0; i < argv.length; i++) {
        const a = argv[i]!
        if (a !== TIMEOUT_FLAG) {
          rest.push(a)
          continue
        }
        const v = argv[++i]
        const n = Number(v)
        if (v === undefined || v.startsWith('--') || !Number.isFinite(n) || n <= 0)
          throw new ArenaUsageError(`${a} must be a positive number of seconds`)
        timeoutSec = n
      }
      return rest
    },
    interrupted: () => race.signal.aborted,
    cellTimeoutMs: () => (timeoutSec === null ? null : timeoutSec * 1000),
    cell(rt, step) {
      const ctl = new AbortController()
      let reason: ArenaStopReason | null = null
      const stop = (r: ArenaStopReason): void => {
        if (ctl.signal.aborted) return
        reason = r
        ctl.abort(r)
      }
      const onRace = (): void => stop('signal')
      if (race.signal.aborted) onRace()
      else race.signal.addEventListener('abort', onRace, { once: true })
      // ONE hard-stop instant: the advertised `engineStop.deadlineMs` and the wall-clock timer read the same clock.
      const deadlineMs = timeoutSec === null ? undefined : Date.now() + timeoutSec * 1000
      const timer =
        deadlineMs === undefined
          ? null
          : setTimeout(() => stop('wall_clock'), Math.max(0, deadlineMs - Date.now()))
      // Unref'd: a stranded cell is still caught by `settleOrStrand` on `beforeExit`, never masked by the deadline.
      timer?.unref()
      const label = `${step.engineId}@${step.target}`
      const exchangeMetrics = observeCellExchanges(rt)
      /** Set only when the stop (not the engine) settled the run: a deadline firing after the engine returned is moot. */
      let stopped:
        | { readonly reason: ArenaStopReason; readonly counters: Readonly<Record<string, number>> }
        | undefined
      return {
        engineStop: { signal: ctl.signal, ...(deadlineMs !== undefined ? { deadlineMs } : {}) },
        run: work =>
          raceCellStop(work, ctl.signal, label, () => {
            stopped = { reason: reason ?? 'signal', counters: rt.counters() }
            return stoppedCellResult(rt, stopped.counters, step, exchangeMetrics.summary())
          }),
        hostStop(counters, budgetUsd) {
          if (stopped === undefined) return hostCellStop(rt, counters, budgetUsd)
          console.error(`[arena-race] ${label}: cell stopped (stopReason=${stopped.reason})`)
          return {
            ...hostCellStop(rt, stopped.counters, budgetUsd),
            stopReason: stopped.reason,
            topRejectedAttempts: topRejectedAttempts(stopped.counters),
          }
        },
        dispose(): void {
          exchangeMetrics.dispose()
          if (timer !== null) clearTimeout(timer)
          race.signal.removeEventListener('abort', onRace)
        },
      }
    },
    dispose(): void {
      for (const s of STOP_SIGNALS) proc.off(s, onSignal)
    },
  }
}

/** Stop for direct `runExperimentStep` callers outside `main()`: no deadline, no signal handlers. */
export const unarmedArenaRaceStop = (): ArenaRaceStop => createArenaRaceStop(UNARMED_PROCESS)

/**
 * Entry-point exit: with an abandoned engine run still pending (a stopped cell's in-flight LLM / HTTP call keeps the
 * loop alive) exit now — the result document is already on disk; otherwise just set the exit code.
 */
export function exitAfterArenaStop(code: number): void {
  if (abandoned.size > 0) process.exit(code)
  process.exitCode = code
}
