/**
 * `SimRuntime`: the production `HostRuntime` port on S1's virtual timer heap (`stateful-sim.ts`).
 *
 *   - Virtual time moves only when the process is quiescent: no runnable continuation, no in-flight real I/O (SQLite,
 *     `fs`), judged against the resources that were already active when the scan started ({@link resourcesBeyond}). So a
 *     proof deadline never fires because the host was busy, and a loaded machine sees the same schedule.
 *   - The order of timers that share a deadline is a seeded pick; `trace()` is what two runs of one seed must agree on.
 *   - `sim:foreign_async`: a real timer still armed at a quiescent point is wall-clock work the seed does not control.
 *   - `inv:no_leak`: a virtual timer or `deadline()` handle still armed once the scan settled was never disposed.
 *
 * Never `async_hooks`: the prove host refuses every round while promise hooks are active.
 */
import fsPromises from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { type HostRuntime, hostRuntimeOver } from '../../src/server/core/fx/host-runtime.ts'
import { DeterministicScheduler, InvariantFailure, mulberry32 } from './stateful-sim.ts'

/** Virtual epoch of every simulated run: stamps are a function of the seed, never of the host's date. */
export const SIM_EPOCH_MS = Date.UTC(2026, 0, 1)

/** One scheduler step: a seeded pick among `of` runnables due at once, or the timer it fired (`of: 1`). */
export interface SimStep {
  readonly atMs: number
  readonly pick: number
  readonly of: number
}

export interface SimLeaks {
  readonly timers: number
  readonly deadlines: number
}

/** What quiescence cost: real event-loop work the harness spends to prove nothing outside virtual time is pending. */
export interface SimStats {
  readonly settles: number
  readonly turns: number
  /** Turns that saw in-flight real I/O. */
  readonly busyTurns: number
  /** The closing run of idle turns of every settle (`QUIESCENT_TURNS` each): the fixed price of the leak detector. */
  readonly idleTailTurns: number
  /** Real time inside `settle`, the scan's own continuations included (they run on the same turns). */
  readonly settleRealMs: number
}

export interface SimRuntime extends HostRuntime {
  /** Drive `scan` to completion in virtual time (once per runtime). */
  run<T>(scan: () => Promise<T>): Promise<T>
  /** Step only the wall clock (an NTP / suspend jump); no timer moves. */
  jumpWall(ms: number): void
  /**
   * Declare one real timer a third-party client arms around a simulated call (the OpenAI SDK's request backstop); the
   * returned release says the call settled. More or fewer real timers than declared is foreign async.
   */
  attributeRealTimer(): () => void
  /** Handles still armed: `timers` counts every one, `deadlines` those armed through `deadline()`. */
  leaks(): SimLeaks
  /** Real resources seen at a quiescent point that virtual time does not own (`Timeout` = a raw `setTimeout`). */
  foreignAsync(): readonly string[]
  /** Throws `sim:foreign_async` / `inv:no_leak` unless the scan ran wholly on this runtime and released it. */
  assertClean(): void
  /** Every schedule pick and timer firing with its virtual instant, in order. */
  trace(): readonly SimStep[]
  stats(): SimStats
}

const eventLoopTurn = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

const isTimer = (resource: string): boolean => resource === 'Timeout'

/**
 * Consecutive idle turns that count as quiescence. A closing handle (a relay socket) is no longer an active resource
 * but still wakes its closer one turn later, and such closes chain.
 */
const QUIESCENT_TURNS = 8

/** Resources active now beyond `baseline`'s count of each name: the multiset difference, split by {@link isTimer}. */
function resourcesBeyond(baseline: ReadonlyMap<string, number>): {
  timers: number
  others: number
} {
  const seen = new Map<string, number>()
  const beyond = { timers: 0, others: 0 }
  for (const name of process.getActiveResourcesInfo()) {
    const nth = (seen.get(name) ?? 0) + 1
    seen.set(name, nth)
    if (nth > (baseline.get(name) ?? 0)) beyond[isTimer(name) ? 'timers' : 'others'] += 1
  }
  return beyond
}

const countByName = (names: readonly string[]): ReadonlyMap<string, number> => {
  const counts = new Map<string, number>()
  for (const name of names) counts.set(name, (counts.get(name) ?? 0) + 1)
  return counts
}

/**
 * Open this process's lazy stdout and stderr, so the baseline holds them. Node opens both when it spawns the first worker
 * thread (the prove preflight's), and a piped one then stays an active resource for the life of the process: opened
 * inside a scan, it would read as real I/O that never ends.
 */
const openProcessStreams = (): void => {
  void process.stdout
  void process.stderr
}

interface FsCalls {
  inFlight: number
}

/** The scans counting `node:fs/promises` calls now; with none, the installed wrappers only pass calls through. */
const fsCounters = new Set<FsCalls>()
let fsPromisesTracked = false

/**
 * Wrap `node:fs/promises` once per process: re-exporting the builtin's ESM bindings on every scan is not free. Each call
 * is counted on the counters open when it started, so one that outlives an aborted scan never reaches a later scan's.
 */
function installFsTracking(): void {
  if (fsPromisesTracked) return
  fsPromisesTracked = true
  const calls = fsPromises as unknown as Record<string, unknown>
  for (const [name, call] of Object.entries(calls)) {
    if (typeof call !== 'function') continue
    calls[name] = function (this: unknown, ...args: unknown[]): unknown {
      const result: unknown = Reflect.apply(call, this, args)
      if (fsCounters.size === 0 || !(result instanceof Promise)) return result
      const counted = [...fsCounters]
      for (const counter of counted) counter.inFlight += 1
      const settled = (): void => {
        for (const counter of counted) counter.inFlight -= 1
      }
      result.then(settled, settled)
      return result
    }
  }
  syncBuiltinESMExports()
}

/**
 * Count in-flight `node:fs/promises` calls until `release()`: Node does not list a `FileHandle` being opened among its
 * active resources, so a scratch write would otherwise look like quiescence while the thread pool still holds it.
 */
function trackFsPromises(): { readonly inFlight: () => number; release(): void } {
  installFsTracking()
  const counter: FsCalls = { inFlight: 0 }
  fsCounters.add(counter)
  return { inFlight: () => counter.inFlight, release: () => void fsCounters.delete(counter) }
}

export function createSimRuntime(seed: number): SimRuntime {
  const draw = mulberry32(seed)
  const steps: SimStep[] = []
  const foreign = new Set<string>()
  const armedDeadlines = new Set<object>()
  const attributed = new Set<symbol>()
  let wallOffsetMs = SIM_EPOCH_MS
  let baseline: ReadonlyMap<string, number> | null = null
  let fsWork = (): number => 0
  const stats = { settles: 0, turns: 0, busyTurns: 0, idleTailTurns: 0, settleRealMs: 0 }

  const settle = async (): Promise<void> => {
    if (baseline === null) throw new Error('SimRuntime: settled before run()')
    const startedMs = performance.now()
    let idleTurns = 0
    while (idleTurns < QUIESCENT_TURNS) {
      await eventLoopTurn()
      stats.turns += 1
      const { timers, others } = resourcesBeyond(baseline)
      const busy = fsWork() > 0 || others > 0
      if (busy) stats.busyTurns += 1
      idleTurns = busy ? 0 : idleTurns + 1
      if (idleTurns === QUIESCENT_TURNS && timers !== attributed.size)
        foreign.add(`Timeout=${timers} attributed=${attributed.size}`)
    }
    stats.settles += 1
    stats.idleTailTurns += idleTurns
    stats.settleRealMs += performance.now() - startedMs
  }
  const scheduler = new DeterministicScheduler(of => {
    const pick = Math.floor(draw() * of)
    steps.push({ atMs: scheduler.nowMs(), pick, of })
    return pick
  }, settle)

  const base = hostRuntimeOver({
    monotonicNow: () => scheduler.nowMs(),
    wallNow: () => wallOffsetMs + scheduler.nowMs(),
    schedule: (ms, fire) => {
      const id = scheduler.scheduleAfter(Math.max(0, ms), () => {
        steps.push({ atMs: scheduler.nowMs(), pick: 0, of: 1 })
        fire()
      })
      return { dispose: () => void scheduler.cancel(id) }
    },
  })
  const leaks = (): SimLeaks => ({
    timers: scheduler.pendingTimerCount(),
    deadlines: armedDeadlines.size,
  })
  return {
    ...base,
    deadline: ms => {
      const handle = base.deadline(ms)
      armedDeadlines.add(handle)
      const release = (): void => void armedDeadlines.delete(handle)
      handle.signal.addEventListener('abort', release, { once: true })
      return {
        signal: handle.signal,
        dispose: () => {
          release()
          handle.dispose()
        },
      }
    },
    run: async <T>(scan: () => Promise<T>): Promise<T> => {
      if (baseline !== null) throw new Error('SimRuntime: one scan per runtime')
      openProcessStreams()
      baseline = countByName(process.getActiveResourcesInfo())
      const fs = trackFsPromises()
      fsWork = fs.inFlight
      let result: { readonly value: T } | null = null
      try {
        await scheduler.run([async () => void (result = { value: await scan() })])
      } finally {
        fs.release()
      }
      if (fs.inFlight() !== 0)
        throw new InvariantFailure('sim:foreign_async', `fs calls in flight: ${fs.inFlight()}`)
      return result!.value
    },
    jumpWall: ms => void (wallOffsetMs += ms),
    attributeRealTimer: () => {
      const id = Symbol('real timer')
      attributed.add(id)
      return () => void attributed.delete(id)
    },
    leaks,
    foreignAsync: () => [...foreign],
    assertClean: () => {
      if (foreign.size > 0)
        throw new InvariantFailure('sim:foreign_async', `real resources: ${[...foreign].join(',')}`)
      const { timers, deadlines } = leaks()
      if (timers > 0)
        throw new InvariantFailure('inv:no_leak', `timers=${timers} deadline=${deadlines}`)
    },
    trace: () => steps,
    stats: () => ({ ...stats }),
  }
}
