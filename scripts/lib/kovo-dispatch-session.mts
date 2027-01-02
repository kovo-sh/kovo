/**
 * The session of a dispatched job: one state per stream, stored in `<state>/dispatch-jobs/<stream>.json`, written only by
 * `changeSession`. Who may write is not stored here: it is the process that holds the stream's claim
 * (kovo-dispatch-repair-claim.mts), which every dispatcher takes before it touches the work folder.
 *
 * A process killed before the write leaves the old state with a dead owner. What goes with a change (a transcript, the
 * folder) is removed before the write, so the next dispatcher finds either all of it or less, never a wrong owner.
 */
import { mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'
import { err, ok, type Result, tryResult } from '../../src/server/core/fx/result.ts'
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  machine,
  states,
  take,
} from '../../src/server/interlock/machine.ts'
import {
  type BootIdentity,
  type OwnerAlive,
  ownerAlive,
  parseBootIdentity,
  sameOwner,
} from './boot-safe-lock.mts'
import { type WorkerSessionFacts, sessionFacts } from './kovo-dispatch-worker-session.mts'
import {
  acquireBrokerClaim,
  repairClaimLastHolder,
  repairClaimOwner,
  repairClaimPath,
} from './kovo-dispatch-repair-claim.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { judgeUnreadableOwner, readStateRecord } from './state-record-read.mts'

type Env = Readonly<Record<string, string | undefined>>
const SCHEMA = 'kovo.dispatch-job/v1'

/** One dispatch of a stream. A process dispatches a stream once at a time, so `pid` and `startedAt` name it. */
export interface Dispatch {
  readonly branch: string
  readonly worktreePath: string
  readonly pid: number
  /** `pid-only`: written before boot identities. */
  readonly owner: BootIdentity | 'pid-only'
  /** ISO-8601 instant this dispatcher first armed the job: the landing freshness anchor. */
  readonly startedAt: string
}
export const sameDispatch = (a: Dispatch, b: Dispatch): boolean =>
  a.pid === b.pid && a.startedAt === b.startedAt
/** False only when the owner is proven dead. Nobody here can check a process of another host. */
export const mayLive: OwnerAlive = (pid, id) =>
  (id !== null && id.host !== hostname()) || ownerAlive(pid, id)
export const dispatcherAlive = (d: Dispatch): boolean =>
  mayLive(d.pid, d.owner === 'pid-only' ? null : d.owner)

const text: Field<string> = {
  read: raw => {
    if (typeof raw === 'string') return raw
    throw new Error(`Not a text: ${JSON.stringify(raw)}`)
  },
}
const job: Field<Dispatch> = {
  read: raw => {
    if (typeof raw !== 'object' || raw === null) throw new Error('Not a dispatch')
    const pid: unknown = Reflect.get(raw, 'pid')
    if (typeof pid !== 'number' || !Number.isSafeInteger(pid) || pid <= 0)
      throw new Error(`Not a process id: ${JSON.stringify(pid)}`)
    return {
      branch: text.read(Reflect.get(raw, 'branch')),
      worktreePath: text.read(Reflect.get(raw, 'worktreePath')),
      pid,
      owner: parseBootIdentity(Reflect.get(raw, 'owner')) ?? 'pid-only',
      startedAt: text.read(Reflect.get(raw, 'startedAt')),
    }
  },
}
const session: Field<WorkerSessionFacts> = {
  read: raw => {
    const facts = sessionFacts(raw)
    if (facts !== null) return facts
    throw new Error(`Not a worker session: ${JSON.stringify(raw)}`)
  },
}

export const Session = states('scripts.kovo-dispatch-session.Session', {
  /** No dispatcher ever recorded this stream. */
  Free: {},
  /** Dispatched; no worker has reported yet. */
  Armed: { job },
  /** The last worker kept a session that a repair can resume. */
  Kept: { job, session },
  /** The last worker ran on `node` and kept none (a codex / agy backend, an older remote worker-exec). */
  Bare: { job, node: text },
  Landed: { job },
  Failed: { job, reason: text },
  Cancelled: { job, reason: text },
})
export type Session = AnyOf<typeof Session>

export const OnSession = events('scripts.kovo-dispatch-session.OnSession', {
  /** A fresh worker is about to start. */
  Dispatch: { job },
  /** A repair turn of the same dispatcher is about to start on the kept session. */
  Resume: { job },
  KeptSession: { job, session },
  KeptNone: { job, node: text },
  Land: { job },
  Fail: { job, reason: text },
  Cancel: { job, reason: text },
})
type OnSession = AnyOf<typeof OnSession>

type Running = Extract<Session, { kind: 'Armed' | 'Kept' | 'Bare' }>
const arm = (_: Session, e: { readonly job: Dispatch }) => Session.Armed({ job: e.job })
/** Only the dispatcher that armed the job reports on it or ends it. */
const mine =
  <E extends { readonly job: Dispatch }>(to: (now: Running, e: E) => Session) =>
  (now: Running, e: E) =>
    sameDispatch(now.job, e.job) ? to(now, e) : ('another_dispatch' as const)
const running = {
  Dispatch: arm,
  Resume: arm,
  KeptSession: mine((now, e: Extract<OnSession, { kind: 'KeptSession' }>) =>
    Session.Kept({ job: now.job, session: e.session }),
  ),
  KeptNone: mine((now, e: Extract<OnSession, { kind: 'KeptNone' }>) =>
    Session.Bare({ job: now.job, node: e.node }),
  ),
  Land: mine(now => Session.Landed({ job: now.job })),
  Fail: mine((now, e: Extract<OnSession, { kind: 'Fail' }>) =>
    Session.Failed({ job: now.job, reason: e.reason }),
  ),
  Cancel: mine((now, e: Extract<OnSession, { kind: 'Cancel' }>) =>
    Session.Cancelled({ job: now.job, reason: e.reason }),
  ),
}
const over = {
  Dispatch: arm,
  Resume: arm,
  KeptSession: 'another_dispatch',
  KeptNone: 'another_dispatch',
  Land: 'another_dispatch',
  Fail: 'another_dispatch',
  Cancel: 'another_dispatch',
} as const
const rules = machine<typeof Session, typeof OnSession, 'another_dispatch'>(Session, OnSession, {
  Free: { restarted: ignore, on: over },
  Armed: { restarted: ignore, on: running },
  Kept: {
    restarted: ignore,
    on: {
      ...running,
      Resume: (now, e) =>
        sameDispatch(now.job, e.job)
          ? Session.Kept({ job: e.job, session: now.session })
          : arm(now, e),
      /** A resumed worker that never spawned leaves the session as it was. */
      KeptNone: (now, e) => (sameDispatch(now.job, e.job) ? ignore : 'another_dispatch'),
    },
  },
  Bare: { restarted: ignore, on: running },
  Landed: { restarted: ignore, on: over },
  Failed: { restarted: ignore, on: over },
  Cancelled: { restarted: ignore, on: over },
})

// The record keeps the format that running programs read and write: `state.kind`, and null for what is not there.

const recordPath = (stream: string, env: Env) =>
  join(resolveKovoStateDir(env), 'dispatch-jobs', `${stream}.json`)

const ENDED = { landed: 'Landed', failed: 'Failed', cancelled: 'Cancelled' } as const

function load(raw: unknown, stream: string): Session {
  const r = Object(raw)
  if (r.schema !== SCHEMA || r.stream !== stream) throw new Error('off-schema record')
  const stored: unknown = r.state?.kind
  const kind =
    stored === 'running'
      ? r.session
        ? 'Kept'
        : r.node
          ? 'Bare'
          : 'Armed'
      : Object.entries(ENDED).find(([word]) => word === stored)?.[1]
  return rules.read({ kind, job: r, reason: r.state?.reason, session: r.session, node: r.node })
}

/** How the record spells the state. */
export const storedKind = (s: Exclude<Session, { kind: 'Free' }>) =>
  Object.entries(ENDED).find(([, kind]) => kind === s.kind)?.[0] ?? 'running'

function save(stream: string, s: Session, env: Env): void {
  if (s.kind === 'Free') throw new Error('A recorded stream never becomes free again')
  const { owner, ...rest } = s.job
  const kept = s.kind === 'Kept' ? s.session : null
  const record = {
    ...{ schema: SCHEMA, stream, ...rest, owner: owner === 'pid-only' ? null : owner },
    ...{ session: kept, node: s.kind === 'Bare' ? s.node : (kept?.node ?? null) },
    state: { kind: storedKind(s), ...('reason' in s ? { reason: s.reason } : {}) },
    updatedAt: new Date().toISOString(),
  }
  const file = recordPath(stream, env)
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(record)}\n`, { mode: 0o600 })
  renameSync(tmp, file)
}

type Unreadable = {
  readonly kind: 'unreadable'
  readonly why: string
  readonly text: string | null
}

export function readSession(stream: string, env: Env): Result<Session, Unreadable> {
  const read = readStateRecord(recordPath(stream, env), raw => ({ raw }))
  if (read.kind === 'absent') return ok(Session.Free())
  if (read.kind === 'unreadable') return err(read)
  return tryResult(
    () => load(read.value.raw, stream),
    e => ({ kind: 'unreadable', why: (e as Error).message, text: read.text }) as const,
  )
}

export type Refusal =
  /** Another live dispatcher works on the stream. */
  | { readonly kind: 'claimed'; readonly why: string }
  | { readonly kind: 'another_dispatch'; readonly why: string }
  | { readonly kind: 'unreadable'; readonly why: string }

/**
 * The one writer: under the stream's claim it reads, decides, does what goes with the change (`together`), then stores.
 * A record nobody can read is replaced only when its writer is proven dead.
 */
export function changeSession(
  stream: string,
  env: Env,
  event: OnSession,
  together: (from: Session) => void,
): Result<Session, Refusal> {
  const claim = acquireBrokerClaim(stream, { env })
  if (claim === null) {
    const pid = repairClaimOwner(repairClaimPath(stream, env))
    return err({ kind: 'claimed', why: `the stream is claimed by pid=${pid}` })
  }
  try {
    const read = readSession(stream, env)
    if (!read.ok) {
      const writer = judgeUnreadableOwner(read.error.text, { kind: 'none' }, mayLive)
      if (writer.kind !== 'dead') return err({ kind: 'unreadable', why: read.error.why })
    }
    const from = read.ok ? read.value : Session.Free()
    const done = take(from, rules.decide(from, event), to => {
      together(from)
      save(stream, to, env)
    })
    return done.ok
      ? done
      : err({ kind: done.error, why: 'the record belongs to another dispatch, or has ended' })
  } finally {
    claim.release()
  }
}

/**
 * Was this process the last one to claim the stream? Every implement dispatch claims it, also one that keeps no session and so
 * writes no record. Its worker may outlive it, so a later claim makes the folder that dispatch's for good.
 */
export function lastClaimIsOurs(stream: string, env: Env): boolean {
  const last = repairClaimLastHolder(stream, env)
  return last.kind === 'owned' && last.pid === process.pid && sameOwner(last.pid, last.owner)
}
