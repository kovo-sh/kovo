/**
 * Fast-lane wait marker (LINE-SKIP: a): while `merge-queue-daemon.mjs --fast-lane` waits for the running batch to
 * release the consumer flock, it publishes `<gate-state>/fast-lane-wait.json`. Every rolling-train consumer checks it
 * at its cycle boundary (merge-train-queue.mjs `drainRollingTrain`) and yields (`YIELD_FAST_LANE`) instead of
 * claiming the next batch, so the fast lane takes the flock next. The marker records its writer's boot-safe owner
 * identity (boot-safe-lock.mts): a marker whose owner is gone, from another boot, or whose pid was reused is ignored (a
 * killed fast lane never parks the train). While its marker is published the writer also traps SIGINT/SIGTERM to remove it
 * before exiting (128 + signo); the trap lives exactly as long as the marker, so once the flock is taken the default
 * signal action is back and a SIGTERM still kills a fast lane blocked in a synchronous merge-batch at once (the kernel
 * then releases the fd flock). `--status` shows the live wait.
 */
import { mkdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import { readStateRecord } from './state-record-read.mts'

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

/**
 * Publish (or refresh) this process's wait (tmp + rename: a reader never sees a torn marker) and trap SIGINT/SIGTERM
 * until `clearFastLaneWait` withdraws it.
 */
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
  armSignalCleanup(stateDir)
  writeFileSync(tmp, `${JSON.stringify(rec)}\n`)
  renameSync(tmp, file)
}

const decodeWait = (v: unknown): FastLaneWait | null => {
  const raw = v as (Omit<FastLaneWait, 'owner'> & { owner?: unknown }) | null
  if (raw?.schema !== WAIT_SCHEMA || !Number.isInteger(raw.pid)) return null
  return { ...raw, owner: parseBootIdentity(raw.owner) }
}

/**
 * The live wait marker, or null (absent, foreign schema, or its owner is gone / of another boot / a reused pid). Read
 * through the shared state-record reader: a torn marker (a host crash after tmp + rename) is no live wait either (the
 * marker is advisory, so ignoring it only delays a fast lane; its writer rewrites it on its next publish).
 */
export function readFastLaneWait(
  stateDir: string,
  alive: (pid: number, owner: BootIdentity | null) => boolean = ownerAlive,
): FastLaneWait | null {
  const read = readStateRecord(fastLaneWaitPath(stateDir), decodeWait)
  if (read.kind !== 'parsed') return null
  const rec = read.value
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

/**
 * Remove the marker iff this process owns it (never another fast lane's wait), and restore the default SIGINT/SIGTERM
 * action: the trap must not outlive the wait, or a signal to a fast lane busy in synchronous merge-batch work would
 * only queue until the event loop turns (an operator stop lost, the consumer flock held until SIGKILL).
 */
export function clearFastLaneWait(stateDir: string): void {
  disarmSignalCleanup()
  const rec = readFastLaneWait(stateDir, () => true)
  if (rec?.pid !== process.pid) return
  try {
    unlinkSync(fastLaneWaitPath(stateDir))
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
  }
}

const SIGNAL_EXIT_CODES = { SIGINT: 130, SIGTERM: 143 } as const
type TrappedSignal = keyof typeof SIGNAL_EXIT_CODES

/** The live trap (null: default signal actions). One per process: the fast lane publishes one wait. */
let armed: ((sig: TrappedSignal) => void) | null = null

/**
 * Trap SIGINT/SIGTERM while the marker is on disk: a signal would otherwise skip `waitForFlock`'s
 * `finally { endWait() }` and leave the marker behind. The handler removes it and exits 128 + signo.
 */
function armSignalCleanup(stateDir: string): void {
  if (armed) return
  const onSignal = (sig: TrappedSignal): void => {
    clearFastLaneWait(stateDir)
    process.exit(SIGNAL_EXIT_CODES[sig])
  }
  armed = onSignal
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
}

function disarmSignalCleanup(): void {
  if (!armed) return
  process.off('SIGINT', armed)
  process.off('SIGTERM', armed)
  armed = null
}

/** `--status` line for a live wait (null when no fast lane waits). */
export function fastLaneWaitStatusLine(w: FastLaneWait | null): string | null {
  if (!w) return null
  return (
    `  FAST_LANE_WAITING pid=${w.pid} since=${w.since} holder=${w.holderPid ?? 'unknown'} ` +
    `branches=${w.branches.join(',')}`
  )
}
