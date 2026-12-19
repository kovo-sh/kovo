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

/**
 * Take every wave stream's subsystem lock (PID liveness only: the drainer holds them until that wave's dispatch child
 * closes), all or none. A foreign holder that won a key since planning refuses the whole wave for this tick.
 */
export function lockWaveItems(
  items: readonly BacklogItem[],
  locks: DrainerLocks,
): SubsystemLockResult {
  const held: (() => void)[] = []
  const keys: string[] = []
  const release = () => held.splice(0).forEach(drop => drop())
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
    held.push(lock.release)
    keys.push(...lock.keys)
  }
  return { ok: true, keys: [...new Set(keys)].sort(), release }
}
