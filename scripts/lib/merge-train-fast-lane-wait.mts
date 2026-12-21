/**
 * Fast-lane wait marker (LINE-SKIP: a): while `merge-queue-daemon.mjs --fast-lane` waits for the running batch to
 * release the consumer flock, it publishes `<gate-state>/fast-lane-wait.json`. Every rolling-train consumer checks it
 * at its cycle boundary (merge-train-queue.mjs `drainRollingTrain`) and yields (`YIELD_FAST_LANE`) instead of
 * claiming the next batch, so the fast lane takes the flock next. The marker records its writer's boot-safe owner
 * identity (boot-safe-lock.mts): a marker whose owner is gone, from another boot, or whose pid was reused is ignored (a
 * killed fast lane never parks the train). `withFastLaneWaitSignalCleanup` also removes the marker on SIGINT/SIGTERM.
 * `--status` shows the live wait.
 */
import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'

const WAIT_FILE = 'fast-lane-wait.json'
const WAIT_SCHEMA = 'kovo.merge-train.fast-lane-wait/v1'

export interface FastLaneWait {
  readonly schema: typeof WAIT_SCHEMA
  readonly pid: number
  readonly since: string
  readonly branches: readonly string[]
  /** Pid of the consumer flock holder the fast lane is waiting on (null = unknown). */
  readonly holderPid: number | null
  /** The writer's boot-safe identity (null: a marker written before owner identities, judged by the pid probe). */
  readonly owner: BootIdentity | null
}

export function fastLaneWaitPath(stateDir: string): string {
  return join(stateDir, WAIT_FILE)
}

/** Publish (or refresh) this process's wait (tmp + rename: a reader never sees a torn marker). */
export function writeFastLaneWait(
  stateDir: string,
  w: Omit<FastLaneWait, 'schema' | 'pid' | 'owner'>,
): void {
  const file = fastLaneWaitPath(stateDir)
  mkdirSync(stateDir, { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  const rec: FastLaneWait = {
    schema: WAIT_SCHEMA,
    pid: process.pid,
    ...w,
    owner: bootIdentity(process.pid),
  }
  writeFileSync(tmp, `${JSON.stringify(rec)}\n`)
  renameSync(tmp, file)
}

/** The live wait marker, or null (absent, foreign schema, or its owner is gone / of another boot / a reused pid). */
export function readFastLaneWait(
  stateDir: string,
  alive: (pid: number, owner: BootIdentity | null) => boolean = ownerAlive,
): FastLaneWait | null {
  const file = fastLaneWaitPath(stateDir)
  const text = readIfPresent(file)
  if (text === null) return null
  const raw = JSON.parse(text) as (Omit<FastLaneWait, 'owner'> & { owner?: unknown }) | null
  if (raw?.schema !== WAIT_SCHEMA || !Number.isInteger(raw.pid)) return null
  const rec: FastLaneWait = { ...raw, owner: parseBootIdentity(raw.owner) }
  return alive(rec.pid, rec.owner) ? rec : null
}

/**
 * The live wait a consumer holding the flock yields to: the marker in the gate state dir, i.e. the directory of the
 * consumer's `main-red.lock`. The one reader for every yield point: the rolling train's cycle boundary
 * (merge-train-queue.mjs `drainRollingTrain`) and the speculative pipeline's in-cycle claims (merge-train-speculative.mts).
 */
export function fastLaneWaitBeside(redLockPath: string): FastLaneWait | null {
  return readFastLaneWait(dirname(redLockPath))
}

/** The file's text, or null when it is absent (a single read: no exists-then-read race with a concurrent unlink). */
function readIfPresent(file: string): string | null {
  try {
    return readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** Remove the marker iff this process owns it (never another fast lane's wait). */
export function clearFastLaneWait(stateDir: string): void {
  const rec = readFastLaneWait(stateDir, () => true)
  if (rec?.pid !== process.pid) return
  try {
    unlinkSync(fastLaneWaitPath(stateDir))
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
}

const SIGNAL_EXIT_CODES = { SIGINT: 130, SIGTERM: 143 } as const

/**
 * Run the fast lane with SIGINT/SIGTERM handlers that remove this process's wait marker before exiting with the
 * conventional code (128 + signo): a signal would otherwise skip `waitForFlock`'s `finally { endWait() }` and leave
 * the marker on disk. The handlers are removed once `run` settles.
 */
export async function withFastLaneWaitSignalCleanup<T>(
  stateDir: string,
  run: () => Promise<T>,
): Promise<T> {
  const onSignal = (sig: keyof typeof SIGNAL_EXIT_CODES) => {
    clearFastLaneWait(stateDir)
    process.exit(SIGNAL_EXIT_CODES[sig])
  }
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  try {
    return await run()
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

/** `--status` line for a live wait (null when no fast lane waits). */
export function fastLaneWaitStatusLine(w: FastLaneWait | null): string | null {
  if (!w) return null
  return (
    `  FAST_LANE_WAITING pid=${w.pid} since=${w.since} holder=${w.holderPid ?? 'unknown'} ` +
    `branches=${w.branches.join(',')}`
  )
}
