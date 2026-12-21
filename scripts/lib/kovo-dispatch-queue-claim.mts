/**
 * Atomic go-claim for parked dispatchers (QA bug-hunt 77b38ef76): when `--after-branch` / `--wait-leases`
 * preconditions clear, two parked dispatchers used to check-then-go and both start. Now the release is a claim:
 * under ONE create-only pid mutex (`<runs>/.queue-claims/mutex.pid`, pid-claim.mts: a dead holder is reclaimed, never
 * waited on) the dispatcher re-reads every live reservation and, when none collides with its own, publishes
 * `<runs>/.queue-claims/<pid>.<key>.json` before dropping the mutex. A reservation collides on a shared stream, or on
 * overlapping lease globs only when either side is `exclusive` (OPTIMISTIC-GIT-CONCURRENCY: leases are soft hints).
 * Exactly one of two colliding dispatchers proceeds; the other keeps waiting until the winner releases (dispatch-wide
 * claims on exit, per-node exclusive claims the instant the node terminates) or its pid is dead (pruned on sight): gone,
 * or reused by another process (the reservation's boot-safe `owner`, scripts/lib/boot-safe-lock.mts; a reservation
 * written before it is judged by the pid probe alone).
 * `queueClaimBlocker` is the read-only check of a non-exclusive DAG node against live exclusive claims. The
 * `.`-prefixed directory is skipped by the run-descriptor scan.
 */
import { mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  type BootIdentity,
  bootIdentity,
  type OwnerAlive,
  parseBootIdentity,
  sameOwner,
} from './boot-safe-lock.mts'
import { acquirePidLock, releasePidLock } from './pid-claim.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'

export interface QueueReservation {
  readonly streams: readonly string[]
  readonly files: readonly string[]
  /** Opt-in hard file exclusion; non-exclusive reservations collide on streams only. */
  readonly exclusive: boolean
  /** Claim-file key unique within the pid (`dispatch` for the dispatch-wide claim, else the DAG node id). */
  readonly key: string
}
interface StoredReservation extends QueueReservation {
  readonly pid: number
  readonly owner: BootIdentity | null
}

export type QueueClaim =
  | { readonly kind: 'claimed'; readonly release: () => void }
  | { readonly kind: 'blocked'; readonly why: string }

type Overlap = (a: string, b: string) => boolean

const claimsDir = (stateDir: string) => join(stateDir, '.queue-claims')

const KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/

/** A pre-optimistic reservation (no `exclusive` field) held its files exclusively: read it that way. */
function readReservation(file: string): StoredReservation {
  const r = JSON.parse(readFileSync(file, 'utf8')) as Partial<StoredReservation>
  const strings = (v: unknown) => Array.isArray(v) && v.every(s => typeof s === 'string')
  const exclusive = r?.exclusive ?? true
  if (!Number.isInteger(r?.pid) || !strings(r.streams) || !strings(r.files))
    throw new Error(`queue reservation ${file} is malformed`)
  if (typeof exclusive !== 'boolean') throw new Error(`queue reservation ${file} is malformed`)
  return { ...(r as StoredReservation), exclusive, owner: parseBootIdentity(r.owner) }
}

function overlapWhy(
  mine: QueueReservation,
  other: StoredReservation,
  overlap: Overlap,
): string | null {
  const keys = new Set(other.streams.map(streamKeyOf))
  const stream = mine.streams.find(s => keys.has(streamKeyOf(s)))
  if (stream !== undefined) return `claim:${other.pid}(stream:${streamKeyOf(stream)})`
  if (!mine.exclusive && !other.exclusive) return null
  const files = mine.files.filter(f => other.files.some(g => overlap(f, g)))
  return files.length ? `claim:${other.pid}(${files.join(',')})` : null
}

/** A reservation released between readdir and read (the read-only check holds no mutex) is gone, not malformed. */
function readLiveReservation(file: string): StoredReservation | null {
  try {
    return readReservation(file)
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw err
  }
}

type ClaimDeps = { pid: number; isPidAlive: OwnerAlive; overlap: Overlap }

/** First live foreign reservation colliding with `mine` (dead holders pruned), or null. */
function firstCollision(dir: string, mine: QueueReservation, deps: ClaimDeps): string | null {
  for (const name of readdirSync(dir)) {
    if (!name.endsWith('.json')) continue
    const file = join(dir, name)
    const other = readLiveReservation(file)
    if (other === null || other.pid === deps.pid) continue
    if (!deps.isPidAlive(other.pid, other.owner) || !sameOwner(other.pid, other.owner)) {
      rmSync(file, { force: true })
      continue
    }
    const why = overlapWhy(mine, other, deps.overlap)
    if (why) return why
  }
  return null
}

/** Read-only collision check (no claim published): the blocking reason, or null when `mine` may go. */
export function queueClaimBlocker(
  stateDir: string,
  mine: QueueReservation,
  deps: ClaimDeps,
): string | null {
  const dir = claimsDir(stateDir)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  return firstCollision(dir, mine, deps)
}

/** One non-blocking claim attempt (call it only once every other precondition cleared). */
export function tryQueueClaim(
  stateDir: string,
  mine: QueueReservation,
  deps: ClaimDeps,
): QueueClaim {
  if (!KEY_RE.test(mine.key))
    throw new Error(`queue claim key ${JSON.stringify(mine.key)} is invalid`)
  const dir = claimsDir(stateDir)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const mutex = { stateDir: dir, pidFile: join(dir, 'mutex.pid') }
  if (!acquirePidLock(mutex, { pid: deps.pid, isAlive: deps.isPidAlive }))
    return { kind: 'blocked', why: 'claim:mutex-busy' }
  try {
    const why = firstCollision(dir, mine, deps)
    if (why) return { kind: 'blocked', why }
    const own = join(dir, `${deps.pid}.${mine.key}.json`)
    const tmp = `${own}.tmp`
    const rec = { pid: deps.pid, owner: bootIdentity(deps.pid), ...mine }
    writeFileSync(tmp, JSON.stringify(rec), { mode: 0o600 })
    renameSync(tmp, own)
    return { kind: 'claimed', release: () => rmSync(own, { force: true }) }
  } finally {
    releasePidLock(mutex, { pid: deps.pid })
  }
}
