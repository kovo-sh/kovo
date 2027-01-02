/**
 * Atomic go-claim for parked dispatchers (QA bug-hunt 77b38ef76): when `--after-branch` / `--wait-leases`
 * preconditions clear, two parked dispatchers used to check-then-go and both start. Now the release is a claim:
 * under ONE create-only pid mutex (`<runs>/.queue-claims/mutex.pid`, pid-claim.mts: a dead holder is reclaimed, never
 * waited on) the dispatcher re-reads every live reservation and, when none collides with its own, publishes
 * `<runs>/.queue-claims/<pid>.<key>.json` before dropping the mutex. A reservation collides on a shared stream, or on
 * overlapping lease globs only when either side is `exclusive` (OPTIMISTIC-GIT-CONCURRENCY: leases are soft hints).
 * Exactly one of two colliding dispatchers proceeds; the other keeps waiting until the winner's claim is over. A
 * dispatch-wide claim is over when its process is gone; an exclusive one when its job has ended, or its process is gone,
 * and no merge ticket of its stream can land any more (`Claim` below). Gone = no such pid, or the pid was reused by
 * another process (the reservation's boot-safe `owner`, scripts/lib/boot-safe-lock.mts; a reservation
 * written before it is judged by the pid probe alone). Reservations are read through the shared state-record reader
 * (scripts/lib/state-record-read.mts): a torn or zero-length reservation (a host crash after tmp + rename) is judged by
 * the writer its file name embeds (`<pid>.`), so a dead writer's record is pruned and a live one still blocks, and an
 * unreadable record naming no writer blocks (fail closed) instead of throwing on every later check.
 * `queueClaimBlocker` is the read-only check of a non-exclusive DAG node against live exclusive claims. The
 * `.`-prefixed directory is skipped by the run-descriptor scan.
 */
import { mkdirSync, readdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  type AnyOf,
  events,
  ignore,
  live,
  liveMachine,
  nothing,
  oneOf,
  states,
  take,
  words,
} from '../../src/server/interlock/machine.ts'
import {
  type BootIdentity,
  bootIdentity,
  type OwnerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'
import { readDagRuns } from './dag-run-dir-reap.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { acquirePidLock, releasePidLock } from './pid-claim.mts'
import { streamKeyOf } from './merge-train-stream-key.mts'
import {
  judgeUnreadableOwner,
  readStateRecord,
  recordOwnerLive,
  type StateRecordRead,
} from './state-record-read.mts'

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

/** What the merge ticket of a claim's stream can still do to `main`. */
export const Ticket = words({
  Settled: 'nothing',
  MayLand: 'its merge ticket can still land',
  Unknown: 'the merge queue cannot be read',
  /** An operator holds it until the asking job has landed. */
  AfterOurs: 'its merge ticket waits for us',
})
export type Ticket = Exclude<keyof typeof Ticket, 'say'>

const claim = live<StoredReservation>('files')
const Claim = states('scripts.kovo-dispatch-queue-claim.Claim', {
  /** No file. */
  Free: {},
  /** Its job works on the files. */
  Working: { claim },
  /** Its job has ended or its process is gone, but its merge ticket can still change `main`. */
  Landing: { claim },
})
type Claim = AnyOf<typeof Claim>
const OnClaim = events('scripts.kovo-dispatch-queue-claim.OnClaim', {
  Take: { claim },
  /** A job that publishes no claim was at work already. */
  GiveWay: {},
  /** The job has ended, or its process is gone. */
  End: { ticket: oneOf(Ticket) },
})

const working = (_: unknown, e: { readonly claim: StoredReservation }) => Claim.Working(e)
const NotWorking = 'Only a working job can give way.'
const rules = liveMachine<typeof Claim, typeof OnClaim, typeof NotWorking, object>(Claim, OnClaim, {
  Free: { work: nothing, on: { Take: working, GiveWay: NotWorking, End: ignore } },
  Working: {
    work: nothing,
    on: {
      Take: working,
      GiveWay: () => Claim.Free(),
      End: (s, e) => (e.ticket === Ticket.Settled ? Claim.Free() : Claim.Landing(s)),
    },
  },
  Landing: {
    work: nothing,
    on: {
      Take: working,
      GiveWay: NotWorking,
      End: (_, e) => (e.ticket === Ticket.Settled ? Claim.Free() : ignore),
    },
  },
})

/** The only writer of a claim file. `Landing` is not in the file: every reader sees it from the owner and the ticket. */
function move(file: string, now: Claim, event: AnyOf<typeof OnClaim>): Claim {
  const moved = take(now, rules.decide(now, event), to => {
    switch (to.kind) {
      case 'Free':
        return rmSync(file, { force: true })
      case 'Working':
        writeFileSync(`${file}.tmp`, JSON.stringify(to.claim), { mode: 0o600 })
        return renameSync(`${file}.tmp`, file)
      case 'Landing':
        return
      default:
        return assertNever(to)
    }
  })
  if (!moved.ok) throw new Error(`${file}: ${moved.error}`)
  return moved.value
}

export type QueueClaim =
  | {
      readonly kind: 'claimed'
      /** The job has ended. */
      readonly release: () => void
      readonly giveWay: () => void
    }
  | { readonly kind: 'blocked'; readonly why: string }

type Overlap = (a: string, b: string) => boolean

const claimsDir = (stateDir: string) => join(stateDir, '.queue-claims')

const KEY_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
/** `<pid>.<key>.json`: the writer pid every reservation file name embeds. */
const CLAIM_PID_RE = /^([1-9]\d*)\./

const isStrings = (v: unknown) => Array.isArray(v) && v.every(s => typeof s === 'string')

/** A pre-optimistic reservation (no `exclusive` field) held its files exclusively: read it that way. Off-shape: null. */
function decodeReservation(v: unknown): StoredReservation | null {
  const r = v as Partial<StoredReservation> | null
  const exclusive = r?.exclusive ?? true
  if (!Number.isInteger(r?.pid) || !isStrings(r?.streams) || !isStrings(r?.files)) return null
  if (typeof exclusive !== 'boolean') return null
  return { ...(r as StoredReservation), exclusive, owner: parseBootIdentity(r?.owner) }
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

export interface ClaimDeps {
  readonly pid: number
  readonly isPidAlive: OwnerAlive
  readonly overlap: Overlap
  /** The merge ticket of `streams`, as a job of `ours` sees it. */
  readonly ticketOf: (streams: readonly string[], ours: readonly string[]) => Ticket
}

/** The words of `meta.json` for a job that has not ended. */
export const BUSY: ReadonlySet<string> = new Set(['pending', 'active'])

/** Has the job of this live process ended? A job no run of the process names may still work. */
function jobEnded(stateDir: string, c: StoredReservation, isPidAlive: OwnerAlive): boolean {
  const jobs = readDagRuns(stateDir, isPidAlive).flatMap(e =>
    e.kind === 'readable' && e.ownerLive && e.meta.pid === c.pid
      ? e.meta.nodes.filter(n => n.id === c.key)
      : [],
  )
  return jobs.length > 0 && jobs.every(n => !BUSY.has(n.status))
}

/** Only an exclusive claim outlives its job. */
const ticketOf = (c: QueueReservation, ours: readonly string[], deps: ClaimDeps): Ticket =>
  c.exclusive ? deps.ticketOf(c.streams, ours) : Ticket.Settled

/**
 * The block reason of an unreadable reservation, or null once it is pruned: a writer proven dead (or this very pid,
 * which never tears its own record) frees it; a live writer, or a file name naming none, blocks (fail closed).
 */
function unreadableWhy(
  file: string,
  name: string,
  read: Extract<StateRecordRead<StoredReservation>, { kind: 'unreadable' }>,
  deps: ClaimDeps,
): string | null {
  const m = CLAIM_PID_RE.exec(name)
  const pid = m === null ? null : Number(m[1])
  const hint = pid === null ? ({ kind: 'none' } as const) : ({ kind: 'file-name', pid } as const)
  const owner = pid === deps.pid ? null : judgeUnreadableOwner(read.text, hint, deps.isPidAlive)
  if (owner === null || owner.kind === 'dead') {
    rmSync(file, { force: true })
    return null
  }
  return `claim:${name}(${owner.kind === 'live' ? 'unreadable' : 'unjudgeable'}:${read.why})`
}

/** First foreign claim that stands and collides with `mine` (claims that are over are removed), or null. */
function firstCollision(stateDir: string, mine: QueueReservation, deps: ClaimDeps): string | null {
  const dir = claimsDir(stateDir)
  for (const name of readdirSync(dir)) {
    if (!name.endsWith('.json')) continue
    const file = join(dir, name)
    // A reservation released between readdir and read (the read-only check holds no mutex) is absent, not torn.
    const read = readStateRecord(file, decodeReservation)
    switch (read.kind) {
      case 'absent':
        continue
      case 'unreadable': {
        const why = unreadableWhy(file, name, read, deps)
        if (why) return why
        continue
      }
      case 'parsed': {
        const other = read.value
        if (other.pid === deps.pid) continue
        const why = overlapWhy(mine, other, deps.overlap)
        if (recordOwnerLive(other.pid, other.owner, deps.isPidAlive)) {
          if (why === null) continue
          if (!other.exclusive || !jobEnded(stateDir, other, deps.isPidAlive)) return why
        }
        const ticket = ticketOf(other, mine.streams, deps)
        const now = move(file, Claim.Working({ claim: other }), OnClaim.End({ ticket }))
        if (why !== null && now.kind === 'Landing' && ticket !== Ticket.AfterOurs)
          return `${why}: ${Ticket.say(ticket)}`
        continue
      }
      default:
        assertNever(read)
    }
  }
  return null
}

/** Read-only collision check (no claim published): the blocking reason, or null when `mine` may go. */
export function queueClaimBlocker(
  stateDir: string,
  mine: QueueReservation,
  deps: ClaimDeps,
): string | null {
  mkdirSync(claimsDir(stateDir), { recursive: true, mode: 0o700 })
  return firstCollision(stateDir, mine, deps)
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
    const why = firstCollision(stateDir, mine, deps)
    if (why) return { kind: 'blocked', why }
    const own = join(dir, `${deps.pid}.${mine.key}.json`)
    const rec = { pid: deps.pid, owner: bootIdentity(deps.pid), ...mine }
    const held = move(own, Claim.Free(), OnClaim.Take({ claim: rec }))
    return {
      kind: 'claimed',
      release: () => void move(own, held, OnClaim.End({ ticket: ticketOf(mine, [], deps) })),
      giveWay: () => void move(own, held, OnClaim.GiveWay()),
    }
  } finally {
    releasePidLock(mutex, { pid: deps.pid })
  }
}

/** The release of a claim this same process published before it started itself again (same pid, same file). */
export const heldQueueClaimRelease =
  (stateDir: string, pid: number, key: string): (() => void) =>
  () =>
    rmSync(join(claimsDir(stateDir), `${pid}.${key}.json`), { force: true })
