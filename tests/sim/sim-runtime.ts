/**
 * `SimRuntime`: the production `HostRuntime` port on S1's virtual timer heap (`stateful-sim.ts`).
 *
 *   - Virtual time moves only when the process is quiescent: no runnable continuation, no in-flight real I/O (SQLite,
 *     `fs`), judged against the resources that were already active when the scan started ({@link resourceDelta}). So a
 *     proof deadline never fires because the host was busy, and a loaded machine sees the same schedule.
 *   - The order of timers that share a deadline is a seeded pick; `trace()` is what two runs of one seed must agree on.
 *   - `sim:foreign_async`: a real timer still armed at a quiescent point is wall-clock work the seed does not control.
 *   - `inv:no_leak`: a virtual timer or `deadline()` handle still armed once the scan settled was never disposed.
 *
 * Never `async_hooks`: the prove host refuses every round while promise hooks are active.
 */
import fsPromises from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { resourceDelta } from '../../scripts/lib/resource-delta.mts'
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
}

const eventLoopTurn = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

const isTimer = (resource: string): boolean => resource === 'Timeout'

/**
 * Consecutive idle turns that count as quiescence. A closing handle (a relay socket) is no longer an active resource
 * but still wakes its closer one turn later, and such closes chain.
 */
const QUIESCENT_TURNS = 8

/**
 * Count in-flight `node:fs/promises` calls until `restore()`: Node does not list a `FileHandle` being opened among its
 * active resources, so a scratch write would otherwise look like quiescence while the thread pool still holds it.
 */
function trackFsPromises(): { readonly inFlight: () => number; restore(): void } {
  let inFlight = 0
  const calls = fsPromises as unknown as Record<string, unknown>
  const originals = Object.entries(calls).filter(([, call]) => typeof call === 'function')
  for (const [name, call] of originals)
    calls[name] = function (this: unknown, ...args: unknown[]): unknown {
      const result: unknown = Reflect.apply(call as (...a: unknown[]) => unknown, this, args)
      if (!(result instanceof Promise)) return result
      inFlight += 1
      const settled = (): void => void (inFlight -= 1)
      result.then(settled, settled)
      return result
    }
  syncBuiltinESMExports()
  return {
    inFlight: () => inFlight,
    restore: () => {
      Object.assign(calls, Object.fromEntries(originals))
      syncBuiltinESMExports()
    },
  }
}

export function createSimRuntime(seed: number): SimRuntime {
  const draw = mulberry32(seed)
  const steps: SimStep[] = []
  const foreign = new Set<string>()
  const armedDeadlines = new Set<object>()
  const attributed = new Set<symbol>()
  let wallOffsetMs = SIM_EPOCH_MS
  let baseline: readonly string[] | null = null
  let fsWork = (): number => 0

  const settle = async (): Promise<void> => {
    let idleTurns = 0
    while (idleTurns < QUIESCENT_TURNS) {
      await eventLoopTurn()
      const active = resourceDelta(baseline ?? [], process.getActiveResourcesInfo())
      const busy = fsWork() > 0 || active.some(r => !isTimer(r))
      idleTurns = busy ? 0 : idleTurns + 1
      if (idleTurns === QUIESCENT_TURNS && active.length !== attributed.size)
        foreign.add(`Timeout=${active.length} attributed=${attributed.size}`)
    }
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
      baseline = process.getActiveResourcesInfo()
      const fs = trackFsPromises()
      fsWork = fs.inFlight
      let result: { readonly value: T } | null = null
      try {
        await scheduler.run([async () => void (result = { value: await scan() })])
      } finally {
        fs.restore()
      }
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
  }
}
