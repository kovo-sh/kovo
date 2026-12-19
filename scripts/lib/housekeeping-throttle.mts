/**
 * housekeeping-throttle: kovo-dispatch's periodic, non-blocking trigger for `scripts/kovo-housekeeping.mts --apply`.
 *
 * At most once per HOUSEKEEPING_INTERVAL_MS (stamp file `<state>/housekeeping.last-run`, mtime) a real dispatch
 * spawns the housekeeping run DETACHED (own session, stdio into one `<worker-logs>/kovo-housekeeping-*.log`, unref'd)
 * and returns at once: the dispatch never waits on it, and a closed terminal never reaps it mid-removal. The stamp is
 * touched before the spawn so concurrent dispatches rarely both fire; the housekeeping run's own `flock` is the
 * real single-flight guard. A test runner without its own KOVO_STATE_DIR never triggers it (hermetic).
 */
import { spawn } from 'node:child_process'
import { closeSync, mkdirSync, openSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

// Typed dynamic import (the .mjs ships no typings; kovo-dispatch.mjs already loaded it, so this never cycles).
const { WORKER_LOG_DIRNAME } = (await import(
  new URL('../dispatch-worker.mjs', import.meta.url).href
)) as {
  WORKER_LOG_DIRNAME: string
}

type Env = Readonly<Record<string, string | undefined>>

export const HOUSEKEEPING_INTERVAL_MS = 6 * 3_600_000
const STAMP_FILE = 'housekeeping.last-run'
const SCRIPT = fileURLToPath(new URL('../kovo-housekeeping.mts', import.meta.url))

/** The dispatch / worker log dir (dispatch-worker.mjs `resolveWorkerLogPath`): housekeeping prunes it and logs into it. */
export function workerLogsDir(env: Env): string {
  return env.KOVO_DISPATCH_LOG_DIR?.trim() || join(resolveKovoStateDir(env), WORKER_LOG_DIRNAME)
}

export type HousekeepingSchedule =
  | { readonly kind: 'hermetic' }
  | { readonly kind: 'not-due'; readonly ageMs: number }
  | { readonly kind: 'spawned'; readonly pid: number; readonly log: string }
  | { readonly kind: 'failed'; readonly error: string }

function stampAgeMs(stamp: string, now: number): number | null {
  try {
    return now - statSync(stamp).mtimeMs
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** Spawn the detached housekeeping run for `repo` when the last one started >= HOUSEKEEPING_INTERVAL_MS ago. */
export function scheduleHousekeeping(o: {
  readonly env: Env
  readonly repo: string
  readonly now: number
  readonly say: (line: string) => void
}): HousekeepingSchedule {
  if ((o.env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) && !o.env.KOVO_STATE_DIR)
    return { kind: 'hermetic' }
  try {
    return spawnIfDue(o)
  } catch (err) {
    // Housekeeping never fails the dispatch: the cause is printed, and the next dispatch retries.
    const error = String((err as Error)?.message ?? err)
    o.say(`[kovo-dispatch] HOUSEKEEPING_SCHEDULE_FAILED error=${JSON.stringify(error)}`)
    return { kind: 'failed', error }
  }
}

function spawnIfDue(o: {
  readonly env: Env
  readonly repo: string
  readonly now: number
  readonly say: (line: string) => void
}): HousekeepingSchedule {
  const stateRoot = resolveKovoStateDir(o.env)
  const stamp = join(stateRoot, STAMP_FILE)
  const ageMs = stampAgeMs(stamp, o.now)
  if (ageMs !== null && ageMs < HOUSEKEEPING_INTERVAL_MS) return { kind: 'not-due', ageMs }
  mkdirSync(stateRoot, { recursive: true, mode: 0o700 })
  writeFileSync(stamp, `${new Date(o.now).toISOString()}\n`, { mode: 0o600 })
  const logDir = workerLogsDir(o.env)
  mkdirSync(logDir, { recursive: true, mode: 0o700 })
  const log = join(logDir, `kovo-housekeeping-${o.now}-${process.pid}.log`)
  const fd = openSync(log, 'a', 0o600)
  try {
    const child = spawn(process.execPath, [SCRIPT, '--apply', '--repo', o.repo], {
      detached: true,
      stdio: ['ignore', fd, fd],
      env: { ...o.env },
    })
    child.on('error', err =>
      o.say(`[kovo-dispatch] HOUSEKEEPING_SPAWN_FAILED error=${err.message}`),
    )
    child.unref()
    o.say(`[kovo-dispatch] HOUSEKEEPING_SPAWNED pid=${child.pid ?? 0} log=${log}`)
    return { kind: 'spawned', pid: child.pid ?? 0, log }
  } finally {
    closeSync(fd)
  }
}
