/**
 * Sequential test host for `LiveRoleDenialLedger`: each hop is dispatched only after every prior hop completed, so its
 * `dispatchedAfter` stamp is the ledger's `dispatchOrder()` read at record time (overlap tests stamp explicitly).
 */
import type {
  LiveRoleDenialExchange,
  LiveRoleDenialLedger,
} from '../../src/server/engine/live-role-denial-ledger.ts'

export type SequentialDenialExchange = Omit<LiveRoleDenialExchange, 'dispatchedAfter'>

const stamped = (l: LiveRoleDenialLedger, x: SequentialDenialExchange): LiveRoleDenialExchange => ({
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
