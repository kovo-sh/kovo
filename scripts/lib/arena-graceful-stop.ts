/**
 * How an in-process `scripts/arena-race.ts` cell ends: stranded-await settlement plus the graceful stop, so neither a
 * drained event loop nor an external `timeout` / `SIGTERM` costs a cell its `--out` JSON
 * (canary-20261208T232453-tl1 lost all six cells to `rc=124` + `no cell JSON`).
 *
 *   - `settleOrStrand` / `runCellTeardown`: an await whose promise can no longer settle fails with
 *     `ArenaCellStrandedError` on `beforeExit` instead of Node's `exit=13`; teardown runs every step regardless.
 *   - `--timeout-sec <n>` (alias `--cell-timeout-sec`): a per-cell wall-clock deadline. When it fires the cell stops
 *     with `stopReason: 'wall_clock'` (a clock stop, never `PREMATURE_NON_BUDGET_STOP`).
 *   - `SIGTERM` / `SIGINT` (`process.once`; a second signal keeps Node's default kill): the running cell stops with
 *     `stopReason: 'signal'` and no further cell starts.
 *
 * `KovoEngineConfig` carries no abort signal, so the stop is enforced host-side: the engine run is raced against the
 * cell signal; on a stop the cell result is read from the HOST runtime (counters, metered spend, elapsed time, the
 * coverage summary via `hostCellStop`), never engine self-report, and the normal cell teardown then disposes the
 * runtime so the engine's in-flight calls fail fast. The abandoned engine promise is tracked (its late settlement is
 * logged, never an unhandled rejection) and `exitAfterArenaStop` force-exits only while one is still pending — after
 * the result document has been written synchronously.
 */
import type { CoverageSummary } from '../../src/server/core/coverage/coverage-summary.ts'
import type {
  KovoEngineResult,
  KovoScanRuntime,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { ArenaUsageError } from './arena-cell-runtime.ts'
import { hostCellStop, type CellHostStop } from './arena-host-coverage.ts'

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
const TIMEOUT_FLAGS: ReadonlySet<string> = new Set(['--timeout-sec', '--cell-timeout-sec'])
const REJECTED_PREFIX = 'kernel.rejected.'

/** Host runtime surface a stopped cell is read from (the in-process `createKovoScanRuntime` result). */
export interface ArenaStopRuntime extends Pick<KovoScanRuntime, 'broker' | 'kernel'> {
  readonly allowedOrigins: readonly string[]
  counters(): Readonly<Record<string, number>>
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
 * Host-attested partial result of a stopped cell, from host counters, completed exchanges and the spend meter.
 * The per-oracle confirmation breakdown is only available from the completed engine result.
 */
function stoppedCellResult(
  rt: ArenaStopRuntime,
  step: { readonly engineId: string; readonly target: string },
  http: Pick<KovoEngineResult, 'distinct2xxOps' | 'twoXxRate'>,
): KovoEngineResult & { readonly partialResult: true } {
  const counters = rt.counters()
  return {
    engineId: step.engineId,
    target: step.target,
    confirmedCount: counters['kernel.confirmed'] ?? 0,
    nonAuthzConfirmedCount: 0,
    confirmedByOracle: {},
    ...http,
    turnsUsed: counters['llm.calls'] ?? 0,
    spendUsd: rt.telemetry.spendUsd(),
    elapsedSec: rt.telemetry.elapsedSec(),
    partialResult: true,
  }
}

/** Engine runs abandoned by a stop that have not settled yet (each removes itself once it settles). */
const abandoned = new Set<Promise<unknown>>()

/**
 * Await `work` unless `signal` aborts first; then resolve with `onStop()` and track the abandoned run (its late
 * outcome is logged, never an unhandled rejection) until it settles.
 */
function raceCellStop<T>(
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
    function onAbort(): void {
      settle(() => {
        const tracked = work.then(
          () => console.error(`${label}: engine settled after the stop (result discarded)`),
          (err: unknown) =>
            console.error(
              `${label}: engine failed after the stop (${err instanceof Error ? err.message : String(err)})`,
            ),
        )
        abandoned.add(tracked)
        void tracked.finally(() => abandoned.delete(tracked))
        try {
          resolvePromise(onStop())
        } catch (err) {
          rejectPromise(err)
        }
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

/** Per-cell stop: aborted by the cell's wall-clock deadline or by a race-level signal. */
export interface ArenaCellStop {
  /** The engine run, or — once the cell stops — its host-attested partial result. */
  run(work: Promise<KovoEngineResult>): Promise<KovoEngineResult>
  /** `hostCellStop`, with the attested `wall_clock` / `signal` reason and rejection tuples once a stop fired. */
  hostStop(counters: Readonly<Record<string, number>>, budgetUsd: number): CellHostStop
  dispose(): void
}

/** Race-level stop owner: one per `main()` run; `dispose()` removes the signal handlers. */
export interface ArenaRaceStop {
  /** Strip `--timeout-sec <n>` / `--cell-timeout-sec <n>` (arms the per-cell deadline); returns the rest of argv. */
  parseArgs(argv: readonly string[]): string[]
  /** `true` once SIGTERM / SIGINT reached the race: no further cell starts. */
  interrupted(): boolean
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
        if (!TIMEOUT_FLAGS.has(a)) {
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
      const timer =
        timeoutSec === null ? null : setTimeout(() => stop('wall_clock'), timeoutSec * 1000)
      // Unref'd: a stranded cell is still caught by `settleOrStrand` on `beforeExit`, never masked by the deadline.
      timer?.unref()
      const label = `${step.engineId}@${step.target}`
      const exchangeMetrics = observeCellExchanges(rt)
      /** Set only when the stop (not the engine) settled the run: a deadline firing after the engine returned is moot. */
      let stoppedBy: ArenaStopReason | null = null
      return {
        run: work =>
          raceCellStop(work, ctl.signal, label, () => {
            stoppedBy = reason ?? 'signal'
            return stoppedCellResult(rt, step, exchangeMetrics.summary())
          }),
        hostStop(counters, budgetUsd) {
          const host = hostCellStop(rt, counters, budgetUsd)
          if (stoppedBy === null) return host
          console.error(`[arena-race] ${label}: cell stopped (stopReason=${stoppedBy})`)
          return {
            ...host,
            stopReason: stoppedBy,
            topRejectedAttempts: topRejectedAttempts(counters),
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
