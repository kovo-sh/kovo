/**
 * Post-job placement wake (PLACE_WAKE): a placement wait blocks until the pool frees capacity, never a blind sleep.
 * The release signal is the one the pool already produces: `releasePlacementLease` journals a `release` event to
 * pool-events.jsonl (pool-events `poolEventsPath`) for every lease any placer drops (worker, gate, post-job).
 *   - `mark`: the journal byte offset taken BEFORE a probe, so a release that lands while the probe runs still wakes.
 *   - `wake`: the placement path is synchronous, so the waiting process itself looks at the journal's size every
 *     RELEASE_CHECK_MS (one `stat`, no child) and reads only what was appended, returning on the first `release`. The
 *     caller's probe interval is only the safety bound on a missed event.
 * Reasons: `release` (woken by a journaled release), `timeout` (safety re-probe fired), `journal_off` (pool events
 * disabled: plain sleep), `shared_probe` (another waiter's probe already answered: post-job-pick-turn.mts).
 */
import { closeSync, openSync, readSync, statSync } from 'node:fs'
import * as poolEvents from './pool-events.mjs'

type Env = Record<string, string | undefined>
/** Static (no top-level await: this module sits inside the pool-scheduler import cycle); typed past pool-events.d.mts. */
const { poolEventsDisabled, poolEventsPath } = poolEvents as typeof poolEvents & {
  poolEventsDisabled: (env: Env) => boolean
  poolEventsPath: (env: Env) => string
}

/** The release journal position before a probe (`path` null = pool events disabled: no release signal). */
export interface ReleaseMark {
  readonly path: string | null
  readonly offset: number
}
export type WakeReason = 'release' | 'timeout' | 'journal_off' | 'shared_probe'
/** The saturated-pool wait's clock (default: wall clock; the placement path is synchronous). */
export interface WaitClock {
  readonly now: () => number
  readonly sleep: (ms: number) => void
  readonly mark: (env: Env) => ReleaseMark
  /** Block until a lease release journaled after `since` (at once if one already was), at worst `ms`. */
  readonly wake: (since: ReleaseMark, ms: number) => WakeReason
}

/** How often a waiting process looks at the journal: one `stat` each, so a release is seen within this. */
export const RELEASE_CHECK_MS = 250
const SLEEP_CELL = new Int32Array(new SharedArrayBuffer(4))
const sleepSync = (ms: number): void => void Atomics.wait(SLEEP_CELL, 0, 0, Math.max(0, ms))
const sizeOf = (path: string): number => {
  try {
    return statSync(path).size
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 0
    throw err
  }
}

function releaseMark(env: Env): ReleaseMark {
  if (poolEventsDisabled(env)) return { path: null, offset: 0 }
  const path = poolEventsPath(env)
  return { path, offset: sizeOf(path) }
}

const isRelease = (line: string): boolean => {
  try {
    return (JSON.parse(line) as { type?: unknown })?.type === 'release'
  } catch {
    return false // a foreign or damaged line is no release
  }
}

/** The journal read forward from one position, each appended byte read once. */
export interface ReleaseCursor {
  /** Offset just past the newest `release` since the start (null: none yet), and the journal's size now. */
  look(): { readonly releasedAt: number | null; readonly size: number }
}

export function releaseCursor(path: string, offset: number): ReleaseCursor {
  let at = offset
  let releasedAt: number | null = null
  return {
    look() {
      const size = sizeOf(path)
      if (size < at) {
        // Rotated: a release may be in the part we never read, so it counts as one; its successor is read from 0.
        at = 0
        releasedAt = 0
      }
      if (size <= at) return { releasedAt, size }
      const buf = Buffer.alloc(size - at)
      const fd = openSync(path, 'r')
      let read: number
      try {
        read = readSync(fd, buf, 0, buf.length, at)
      } finally {
        closeSync(fd)
      }
      // Whole lines only: a torn tail is read again once its newline is there.
      const whole = buf.subarray(0, buf.subarray(0, read).lastIndexOf(0x0a) + 1)
      let from = 0
      for (let nl = whole.indexOf(0x0a); nl !== -1; nl = whole.indexOf(0x0a, from)) {
        if (isRelease(whole.toString('utf8', from, nl))) releasedAt = at + nl + 1
        from = nl + 1
      }
      at += whole.length
      return { releasedAt, size }
    },
  }
}

function wakeOnRelease(since: ReleaseMark, ms: number): WakeReason {
  if (since.path === null) {
    sleepSync(ms)
    return 'journal_off'
  }
  const until = Date.now() + ms
  const cursor = releaseCursor(since.path, since.offset)
  for (;;) {
    if (cursor.look().releasedAt !== null) return 'release'
    const left = until - Date.now()
    if (left <= 0) return 'timeout'
    sleepSync(Math.min(RELEASE_CHECK_MS, left))
  }
}

export const wallClock: WaitClock = {
  now: () => Date.now(),
  sleep: sleepSync,
  mark: releaseMark,
  wake: wakeOnRelease,
}

/** The one log line of a finished placement wait (the safety re-probe shows as `timeout`). */
export const placeWakeLine = (job: string, reason: WakeReason, sleptMs: number): string =>
  `[kovo-dispatch] PLACE_WAKE job=${job} reason=${reason} slept_ms=${sleptMs}`

/** One placement wait on `clock`, logged as `PLACE_WAKE reason=<WakeReason>`. */
export function placeWake(
  clock: WaitClock,
  say: (line: string) => void,
  job: string,
  since: ReleaseMark,
  ms: number,
): void {
  const t0 = clock.now()
  const reason = clock.wake(since, ms)
  say(placeWakeLine(job, reason, clock.now() - t0))
}
