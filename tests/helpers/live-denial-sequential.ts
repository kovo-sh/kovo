/**
 * Sequential test host for `LiveRoleDenialLedger`: each hop is dispatched only after every prior hop completed, so its
 * `dispatchedAfter` stamp is the ledger's `dispatchOrder()` read at record time (overlap tests stamp explicitly), and its
 * `factLogSeq` the next completion (an explicit `factLogSeq` wins).
 */
import type {
  LiveRoleDenialExchange,
  LiveRoleDenialLedger,
} from '../../src/server/engine/live-role-denial-ledger.ts'

export type SequentialDenialExchange = Omit<LiveRoleDenialExchange, 'dispatchedAfter'>

const stamped = (l: LiveRoleDenialLedger, x: SequentialDenialExchange): LiveRoleDenialExchange => ({
  // Every production feed stamps its host fact-log `seq` (an unstamped hop reads as a Phase-0 backfill in the ledger's
  // same-origin transcript): the sequential host's next completion is exactly the ledger's own next `seq`.
  factLogSeq: l.dispatchOrder() + 1,
  ...x,
  dispatchedAfter: l.dispatchOrder(),
})

export const recordSequential = (l: LiveRoleDenialLedger, x: SequentialDenialExchange): void =>
  l.recordExchange(stamped(l, x))

export const pairSequential = (
  l: LiveRoleDenialLedger,
  owner: SequentialDenialExchange,
  member: SequentialDenialExchange,
): boolean => l.recordPair(stamped(l, owner), stamped(l, member))
