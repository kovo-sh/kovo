import type { BriefLintSkip } from './coord-backlog-drainer-brief.mts'
import type { BacklogItem } from './coord-backlog.mts'
import {
  acquireSubsystemLock,
  coalesceOrDeferTicket,
  subsystemLockPaths,
  type SubsystemLockPaths,
  type SubsystemLockResult,
} from './subsystem-bot-lock.mts'

/** Shared cross-bot subsystem locks (subsystem-bot-lock.mts) and this drainer's holder identity in them. */
export type DrainerLocks = SubsystemLockPaths & { owner: string; pid: number }

export const drainerLocks = (
  env: Record<string, string | undefined>,
  owner: string,
): DrainerLocks => ({
  ...subsystemLockPaths(env),
  owner,
  pid: process.pid,
})

/**
 * Another bot (PMR P0 auto-dispatch) or structural stream holding a file/subsystem key defers the row.
 * A backlog row is its own durable queue, so it is re-planned once the holder releases (never coalesced away).
 */
export function subsystemLockSkip(item: BacklogItem, locks: DrainerLocks): BriefLintSkip | null {
  const decision = coalesceOrDeferTicket({
    ...locks,
    botKind: locks.owner,
    files: item.files,
    issueIds: [],
    ticketId: item.id,
  })
  if (decision.action === 'free') return null
  const { holder, conflictingKeys } = decision
  const tickets = holder.tickets.join(', ')
  return {
    id: item.id,
    file: conflictingKeys.join(', '),
    reason: `subsystem_lock: held by ${holder.botKind} (${holder.owner} pid ${holder.pid}; ${tickets})`,
  }
}

type Held = Extract<SubsystemLockResult, { ok: true }>
/** A wave's locks: `releaseItem` frees one finished stream early, `release` whatever is left. Both are idempotent. */
export type WaveSubsystemLock =
  | (Held & {
      /** Drop `itemId`'s claim; returns how many keys that freed (a key another held item shares stays locked). */
      releaseItem(itemId: string): number
    })
  | Exclude<SubsystemLockResult, Held>

/**
 * Take every wave stream's subsystem lock (PID liveness only: the drainer holds each until its DAG node finishes, at
 * the latest until the wave's dispatch child closes), all or none. A foreign holder that won a key since planning
 * refuses the whole wave for this tick; a throw also frees the items locked before it. Each item holds its own ticket
 * on every key, so the lock dir itself counts the holders of a shared key; a released item is forgotten here, so a
 * later release never touches a re-acquired lock.
 */
export function lockWaveItems(
  items: readonly BacklogItem[],
  locks: DrainerLocks,
): WaveSubsystemLock {
  const held = new Map<string, Held>()
  const releaseItem = (itemId: string): number => {
    const lock = held.get(itemId)
    if (lock === undefined) return 0
    held.delete(itemId)
    lock.release()
    const shared = new Set([...held.values()].flatMap(other => other.keys))
    return lock.keys.filter(key => !shared.has(key)).length
  }
  const release = () => [...held.keys()].forEach(releaseItem)
  try {
    for (const item of items) {
      const lock = acquireSubsystemLock({
        owner: locks.owner,
        botKind: locks.owner,
        files: item.files,
        ticketId: item.id,
        pid: locks.pid,
        ttlMs: null,
        lockDir: locks.lockDir,
      })
      if (!lock.ok) {
        release()
        return lock
      }
      held.set(item.id, lock)
    }
  } catch (err) {
    release()
    throw err
  }
  const keys = [...new Set([...held.values()].flatMap(lock => lock.keys))].sort()
  return { ok: true, keys, release, releaseItem }
}
