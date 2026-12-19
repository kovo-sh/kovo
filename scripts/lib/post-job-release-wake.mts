/**
 * Post-job placement wake (PLACE_WAKE): a placement wait blocks until the pool frees capacity, never a blind sleep.
 * The release signal is the one the pool already produces: `releasePlacementLease` journals a `release` event to
 * pool-events.jsonl (pool-events `poolEventsPath`) for every lease any placer drops (worker, gate, post-job).
 *   - `mark`: the journal byte offset taken BEFORE a probe, so a release that lands while the probe runs still wakes.
 *   - `wake`: the placement path is synchronous, so it blocks on a child (this module run as a script) that scans the
 *     journal past the mark and `fs.watch`es its directory (appends + the rotation rename), exiting 0 on the first
 *     `release`. The caller's probe interval is only the safety bound on a missed event (spawnSync `timeout`).
 * Reasons: `release` (woken by a journaled release), `timeout` (safety re-probe fired), `journal_off` (pool events
 * disabled: plain sleep), `watch_failed` (the watcher could not run: the rest of the interval is slept, never a spin).
 */
import { spawnSync } from 'node:child_process'
import { closeSync, openSync, readSync, statSync, watch } from 'node:fs'
import { basename, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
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
export type WakeReason = 'release' | 'timeout' | 'journal_off' | 'watch_failed'
/** The saturated-pool wait's clock (default: wall clock; the placement path is synchronous). */
export interface WaitClock {
  readonly now: () => number
  readonly sleep: (ms: number) => void
  readonly mark: (env: Env) => ReleaseMark
  /** Block until a lease release journaled after `since` (at once if one already was), at worst `ms`. */
  readonly wake: (since: ReleaseMark, ms: number) => WakeReason
}

const SELF = fileURLToPath(import.meta.url)
const RELEASED_EXIT = 0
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

function wakeOnRelease(since: ReleaseMark, ms: number): WakeReason {
  const t0 = Date.now()
  if (since.path === null) {
    sleepSync(ms)
    return 'journal_off'
  }
  // An exhausted bound never spawns: spawnSync arms no timer for `timeout: 0`, so the watcher would block unbounded
  // (until another process journals a release; a TTL- or dead-pid-dropped lease never does). Answer in-process.
  if (ms <= 0) return releasedSince(since.path, since.offset) ? 'release' : 'timeout'
  const args = [SELF, since.path, String(since.offset)]
  const r = spawnSync(process.execPath, args, { timeout: ms, stdio: 'ignore' })
  if (r.status === RELEASED_EXIT) return 'release'
  if ((r.error as NodeJS.ErrnoException | undefined)?.code === 'ETIMEDOUT') return 'timeout'
  sleepSync(ms - (Date.now() - t0))
  return 'watch_failed'
}

export const wallClock: WaitClock = {
  now: () => Date.now(),
  sleep: sleepSync,
  mark: releaseMark,
  wake: wakeOnRelease,
}

/** One placement wait on `clock`, logged as `PLACE_WAKE reason=<WakeReason>` (the safety re-probe shows as `timeout`). */
export function placeWake(
  clock: WaitClock,
  say: (line: string) => void,
  job: string,
  since: ReleaseMark,
  ms: number,
): void {
  const t0 = clock.now()
  const reason = clock.wake(since, ms)
  say(`[kovo-dispatch] PLACE_WAKE job=${job} reason=${reason} slept_ms=${clock.now() - t0}`)
}

/** A `release` event in the journal past `offset` (a shrunk file was rotated: its successor is read from 0). */
function releasedSince(path: string, offset: number): boolean {
  const size = sizeOf(path)
  const start = size < offset ? 0 : offset
  if (size <= start) return size < offset
  const buf = Buffer.alloc(size - start)
  const fd = openSync(path, 'r')
  try {
    readSync(fd, buf, 0, buf.length, start)
  } finally {
    closeSync(fd)
  }
  return buf
    .toString('utf8')
    .split('\n')
    .some(line => {
      try {
        return (JSON.parse(line) as { type?: unknown })?.type === 'release'
      } catch {
        return false // a torn tail line is re-read whole on the next change event
      }
    })
}

/** Watcher child: exit RELEASED_EXIT on the first release past `offset`; the parent's spawn timeout bounds it. */
function watchForRelease(path: string, offset: number): void {
  const check = (): void => {
    if (releasedSince(path, offset)) process.exit(RELEASED_EXIT)
  }
  const name = basename(path)
  watch(dirname(path), (_event, file) => {
    if (file === null || file === name) check()
  })
  check()
}

if (process.argv[1] === SELF) {
  const [path, offset] = process.argv.slice(2)
  if (!path || !/^\d+$/.test(offset ?? '')) {
    process.stderr.write('usage: post-job-release-wake.mts <pool-events.jsonl> <byte-offset>\n')
    process.exit(2)
  }
  watchForRelease(path, Number(offset))
}
