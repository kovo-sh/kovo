/**
 * `SimRuntime`: the production `HostRuntime` port on S1's virtual timer heap (`stateful-sim.ts`).
 *
 *   - Virtual time moves only when the process is quiescent: no runnable continuation, no in-flight real I/O (a worker
 *     thread, a socket), judged against the resources that were already active when the scan started ({@link resourcesBeyond}). So a
 *     proof deadline never fires because the host was busy, and a loaded machine sees the same schedule.
 *   - `node:fs/promises` completes synchronously ({@link installSyncFsPromises}): the thread pool never orders a schedule.
 *   - The order of timers that share a deadline is a seeded pick; `trace()` is what two runs of one seed must agree on.
 *   - `sim:foreign_async`: a real timer still armed at a quiescent point is wall-clock work the seed does not control.
 *   - `inv:no_leak`: a virtual timer or `deadline()` handle still armed once the scan settled was never disposed.
 *
 * Never `async_hooks`: the prove host refuses every round while promise hooks are active.
 */
import fs from 'node:fs'
import fsPromises from 'node:fs/promises'
import { syncBuiltinESMExports } from 'node:module'
import { Worker } from 'node:worker_threads'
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

/**
 * A turn that blocks in the loop's poll phase, where real I/O is still served as it lands, for at most the 1 ms a timer
 * can wait. An immediate never lets the loop block: a settle spinning on them takes a whole core from the very worker
 * thread it waits for, which on a loaded host multiplies the wait.
 */
const blockingTurn = (): Promise<void> => new Promise(resolve => setTimeout(resolve, 1))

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

/** Worker threads that are running and hold the process open. A pool unrefs an idle one, so it is not work in flight. */
const heldThreads = new Set<Worker>()
const unrefedThreads = new WeakSet<Worker>()
let threadsWatched = false

/**
 * Count live worker threads, which `process.getActiveResourcesInfo()` never lists: without this a scan that waits for one
 * (the code graph parses source in a thread) reads as deadlocked, or virtual time moves past it. Installed once per
 * process; a thread started before the first scan stays uncounted.
 */
function watchThreads(): void {
  if (threadsWatched) return
  threadsWatched = true
  const { ref, unref } = Worker.prototype
  Worker.prototype.ref = function (this: Worker): void {
    unrefedThreads.delete(this)
    Reflect.apply(ref, this, [])
  }
  Worker.prototype.unref = function (this: Worker): void {
    unrefedThreads.add(this)
    Reflect.apply(unref, this, [])
  }
  // Emitted one tick after the constructor: an `unref` right behind it is already recorded.
  process.on('worker', worker => {
    heldThreads.add(worker)
    worker.once('exit', () => heldThreads.delete(worker))
  })
}

const threadsInFlight = (): boolean => [...heldThreads].some(w => !unrefedThreads.has(w))

/** Process groups the host's reaper saw alive when it last looked. */
const dyingGroups = new Set<number>()
let reaperWatched = false

/**
 * Count a killed process group as work in flight until it is gone. The reaper (`disposable-handles.ts#groupExited`) asks with
 * signal 0 and sleeps on a real timer in between: a scan that ends while a child still runs would read as deadlocked.
 * Installed once per process.
 */
function watchReaper(): void {
  if (reaperWatched) return
  reaperWatched = true
  const { kill } = process
  process.kill = (pid, signal) => {
    if (pid >= 0 || signal !== 0) return Reflect.apply(kill, process, [pid, signal])
    dyingGroups.delete(pid) // a group that is gone throws below
    const alive = Reflect.apply(kill, process, [pid, signal])
    dyingGroups.add(pid)
    return alive
  }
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

/** Scans running now; with none, the installed `node:fs/promises` wrappers only pass calls through. */
let openScans = 0
let fsPromisesInstalled = false

/** Handle- and iterator-returning calls: their `*Sync` twins return something else, or do not exist. */
const NO_SYNC_TWIN: ReadonlySet<string> = new Set(['open', 'opendir', 'glob', 'watch', 'lchmod'])

/**
 * During a scan every `node:fs/promises` call does its work synchronously and settles as a microtask. On the thread pool
 * its completion would take a host-dependent number of event-loop turns, so two workers awake at one virtual instant
 * would run in the order the host's disk answered, not the seed's. A call that cannot is refused.
 *
 * Installed once per process: re-exporting the builtin's ESM bindings on every scan is not free.
 */
function installSyncFsPromises(): void {
  if (fsPromisesInstalled) return
  fsPromisesInstalled = true
  const calls = fsPromises as unknown as Record<string, unknown>
  const twins = fs as unknown as Record<string, unknown>
  for (const [name, call] of Object.entries(calls)) {
    if (typeof call !== 'function') continue
    const twin = NO_SYNC_TWIN.has(name) ? undefined : twins[`${name}Sync`]
    const settled = async (args: unknown[]): Promise<unknown> => {
      if (typeof twin !== 'function')
        throw new InvariantFailure(
          'sim:foreign_async',
          `fs/promises.${name} has no synchronous twin`,
        )
      return Reflect.apply(twin, fs, args)
    }
    calls[name] = function (this: unknown, ...args: unknown[]): unknown {
      return openScans > 0 ? settled(args) : Reflect.apply(call, this, args)
    }
  }
  syncBuiltinESMExports()
}

export function createSimRuntime(seed: number): SimRuntime {
  const draw = mulberry32(seed)
  const steps: SimStep[] = []
  const foreign = new Set<string>()
  const armedDeadlines = new Set<object>()
  const attributed = new Set<symbol>()
  let wallOffsetMs = SIM_EPOCH_MS
  let baseline: ReadonlyMap<string, number> | null = null
  const stats = { settles: 0, turns: 0, busyTurns: 0, idleTailTurns: 0, settleRealMs: 0 }

  const settle = async (): Promise<void> => {
    if (baseline === null) throw new Error('SimRuntime: settled before run()')
    const startedMs = performance.now()
    let idleTurns = 0
    let busy = false
    while (idleTurns < QUIESCENT_TURNS) {
      await (busy ? blockingTurn() : eventLoopTurn())
      stats.turns += 1
      const { timers, others } = resourcesBeyond(baseline)
      busy = others > 0 || threadsInFlight() || dyingGroups.size > 0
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
      installSyncFsPromises()
      watchThreads()
      watchReaper()
      openScans += 1
      let result: { readonly value: T } | null = null
      try {
        await scheduler.run([async () => void (result = { value: await scan() })])
      } finally {
        openScans -= 1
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
    stats: () => ({ ...stats }),
  }
}
