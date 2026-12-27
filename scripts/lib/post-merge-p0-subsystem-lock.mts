/**
 * Post-merge P0 auto-dispatch on the shared cross-bot subsystem lock (subsystem-bot-lock.mts; also the coord-backlog
 * drainer's; merge-train orphan repairs take none). One path for bot writers: a P0 group whose file / subsystem keys
 * another bot holds is `coalesced` into that key's pending entry (its ids wait in the shared queue) and spawns
 * nothing. A free group takes the lock as `post-merge-p0:<stream>` under this process's pid, drains every id pending
 * on its keys (the one worker cites each of them), and on a confirmed start hands the lock to the detached supervisor
 * pid: the lock lives exactly as long as the fix-forward worker (PID liveness, no TTL). Fails closed: an unreadable
 * lock dir / queue holds the group (`lock_unreadable`, reason ledgered), never a spawn.
 *
 * Non-bot writers (running registry workers, merge-queue tickets) are still checked first (post-merge-p0-coalesce.mts).
 */
import {
  acquireSubsystemLock,
  coalesceOrDeferTicket,
  deriveSubsystemKeys,
  drainCoalescedTickets,
  subsystemLockPaths,
  transferSubsystemLock,
  type SubsystemLockHolder,
} from './subsystem-bot-lock.mts'
import type { BootIdentity, OwnerAlive } from './boot-safe-lock.mts'
import { type FoldedCoalesce, type FoldedFinding, isOpenP0 } from './post-merge-review-ledger.mts'
import {
  type P0Holder,
  type P0HolderSources,
  coalesceOne,
  findP0Holder,
} from './post-merge-p0-coalesce.mts'
import { type P0DispatchOutcome } from './post-merge-p0-outcome.mts'
import { assertNever } from './merge-infra-verdict.mts'

type Env = Record<string, string | undefined>
const BOT_KIND = 'post-merge-p0'
/** The lock owner name of a fix stream. */
export const p0LockOwner = (stream: string): string => `${BOT_KIND}:${stream}`
const message = (err: unknown): string => String((err as Error)?.message ?? err)
const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

/**
 * The group's lock, held under this process until `handover(pid)` moves it to the detached supervisor; `release()`
 * drops it whoever holds it now (a start failure releases after the handover).
 */
export interface P0SubsystemLock {
  /** Every id the shared queue held on the group's keys (popped: the one worker now owns them). */
  readonly drainedIds: readonly string[]
  /**
   * Take a drained P0's files too (same owner + pid) and drain their keys: the ids now pending there, or null when
   * another holder owns one of them (the P0 is coalesced behind it instead; nothing taken).
   */
  widen(p0: GroupP0): readonly string[] | null
  handover(pid: number): boolean
  release(): void
}
export type P0LockGate =
  | { readonly kind: 'held'; readonly holder: P0Holder }
  | { readonly kind: 'free'; readonly lock: P0SubsystemLock }

type GroupP0 = Pick<FoldedFinding, 'id' | 'file'>

/** First group file whose keys a conflicting holder owns (the file the coalesced row names). */
const conflictFile = (files: readonly string[], conflicting: readonly string[]): string =>
  files.find(f => deriveSubsystemKeys([f]).some(k => conflicting.includes(k))) ?? files[0] ?? ''

const lockHolder = (h: SubsystemLockHolder, file: string): P0Holder => ({
  kind: 'subsystem_lock',
  holder: h.owner,
  file,
})

/** Coalesce behind another bot's key, or take every key of the group's files for `stream` and drain their queue. */
export function takeP0SubsystemLock(p0s: readonly GroupP0[], stream: string, env: Env): P0LockGate {
  const files = [...new Set(p0s.map(f => f.file).filter(Boolean))]
  const owner = p0LockOwner(stream)
  const { pid } = process
  try {
    const { lockDir, queuePath } = subsystemLockPaths(env)
    const ticket = { owner, pid, botKind: BOT_KIND, files, ticketId: stream, lockDir, queuePath }
    for (;;) {
      const decision = coalesceOrDeferTicket({ ...ticket, issueIds: p0s.map(f => f.id) })
      switch (decision.action) {
        case 'coalesced':
        case 'deferred':
          return {
            kind: 'held',
            holder: lockHolder(decision.holder, conflictFile(files, decision.conflictingKeys)),
          }
        case 'free':
          break
        default:
          return assertNever(decision)
      }
      const lock = acquireSubsystemLock({ ...ticket, ttlMs: null })
      if (!lock.ok) continue // a holder won a key since the check: coalesce behind it
      let drainedIds: string[]
      try {
        drainedIds = drainCoalescedTickets({ files, lockDir, queuePath }).issueIds
      } catch (err) {
        lock.release()
        throw err
      }
      const keys = [...lock.keys]
      const releases = [lock.release]
      let heldBy = pid // this process until `handover` moves the keys to the spawned supervisor
      const move = (to: number) =>
        transferSubsystemLock({ lockDir, keys: [...new Set(keys)], owner, from: heldBy, to })
      const release = () => {
        // After a handover (a supervisor killed on start failure): take the keys back, then drop them as their taker.
        if (heldBy !== pid) move(pid)
        heldBy = pid
        releases
          .splice(0)
          .reverse()
          .forEach(drop => drop())
      }
      const widen = (p0: GroupP0): readonly string[] | null => {
        const more = { ...ticket, files: p0.file ? [p0.file] : [], ticketId: `${stream}:${p0.id}` }
        const taken = acquireSubsystemLock({ ...more, ttlMs: null })
        if (!taken.ok) {
          coalesceOrDeferTicket({ ...more, issueIds: [p0.id] }) // popped above: queue it behind that holder
          return null
        }
        keys.push(...taken.keys)
        releases.push(taken.release)
        return drainCoalescedTickets({ files: more.files, lockDir, queuePath }).issueIds
      }
      const handover = (to: number) => {
        const ok = move(to)
        if (ok) heldBy = to
        return ok
      }
      return { kind: 'free', lock: { drainedIds, widen, handover, release } }
    }
  } catch (err) {
    const reason = oneLine(message(err))
    return {
      kind: 'held',
      holder: { kind: 'lock_unreadable', holder: 'subsystem-lock', file: files[0] ?? '', reason },
    }
  }
}

/** One pass's view of the ledger the gate needs (a fresh fold per evaluated group). */
export interface P0GateFold {
  findings: readonly FoldedFinding[]
  coalesced: ReadonlyMap<string, FoldedCoalesce>
  deferrals: ReadonlyMap<string, unknown>
  owners: ReadonlyMap<string, { state: string; pid: number | null; owner: BootIdentity | null }>
}
export type P0GateResult =
  | { readonly kind: 'held'; readonly outcome: P0DispatchOutcome }
  /** `extra`: drained ids still open, undeferred and unowned that the group did not already name. */
  | {
      readonly kind: 'free'
      readonly lock: P0SubsystemLock
      readonly extra: readonly FoldedFinding[]
    }

/**
 * The pre-spawn gate for one P0 group: non-bot holders (registry workers, merge-queue tickets), then the shared
 * subsystem lock. A held group is coalesced (`p0_coalesced` once per id + holder, printed every pass).
 */
export function p0DispatchGate(o: {
  stateDir: string
  env: Env
  sources: P0HolderSources
  fold: () => P0GateFold
  isAlive: OwnerAlive
  say: (line: string) => void
}): (p0s: readonly GroupP0[], stream: string) => Promise<P0GateResult> {
  const held = (p0s: readonly GroupP0[], holder: P0Holder): P0GateResult => {
    const lead = p0s[0]!
    const prior = o.fold().coalesced.get(lead.id)
    return {
      kind: 'held',
      outcome: coalesceOne(lead, holder, prior, { stateDir: o.stateDir, say: o.say }),
    }
  }
  return async (p0s, stream) => {
    const writer = await findP0Holder(p0s, o.sources)
    if (writer) return held(p0s, writer)
    const gate = takeP0SubsystemLock(p0s, stream, o.env)
    if (gate.kind === 'held') return held(p0s, gate.holder)
    const { lock } = gate
    const self = new Set(p0s.map(f => f.id))
    const folded = o.fold()
    const ownedLive = (id: string) => {
      const w = folded.owners.get(id)
      return (
        (w?.state === 'claimed' || w?.state === 'dispatched') &&
        w.pid !== null &&
        o.isAlive(w.pid, w.owner)
      )
    }
    const eligible = (id: string) =>
      folded.findings.find(
        f => f.id === id && isOpenP0(f) && !folded.deferrals.has(f.id) && !ownedLive(f.id),
      )
    // Worklist: each drained P0 rides this worker with its own files locked + drained (their ids join in turn).
    const extra: FoldedFinding[] = []
    const drained = [...lock.drainedIds]
    const seen = new Set(self)
    try {
      for (let i = 0; i < drained.length; i++) {
        const id = drained[i]!
        if (seen.has(id)) continue
        seen.add(id)
        const f = eligible(id)
        const more = f ? lock.widen(f) : null
        if (f && more) {
          extra.push(f)
          drained.push(...more)
        }
      }
    } catch (err) {
      lock.release()
      const reason = oneLine(message(err))
      return held(p0s, {
        kind: 'lock_unreadable',
        holder: 'subsystem-lock',
        file: p0s[0]?.file ?? '',
        reason,
      })
    }
    if (drained.length)
      o.say(
        `POST_MERGE_P0_DRAINED stream=${stream} drained=${[...new Set(drained)].join(',')} ` +
          `named=${[...self, ...extra.map(f => f.id)].join(',')}`,
      )
    return { kind: 'free', lock, extra }
  }
}
