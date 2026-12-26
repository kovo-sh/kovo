/**
 * Sequential test host for `LiveRoleDenialLedger`: each hop is dispatched only after every prior hop completed, so its
 * `dispatchedAfter` stamp is the ledger's `dispatchOrder()` read at record time (overlap tests stamp explicitly), and its
 * `factLogSeq` the next completion (an explicit `factLogSeq` wins).
 */
import { sessionReadingOf } from '../../src/server/engine/live-role-denial-alive.ts'
import type {
  LiveRoleDenialExchange,
  LiveRoleDenialLedger,
} from '../../src/server/engine/live-role-denial-ledger.ts'

/** Fixture shorthand of a hop's host order and session custody (absent `factLogSeq`: an unsequenced hop). */
export interface CustodyShorthand {
  readonly factLogSeq?: number
  readonly sessionGeneration?: string | null
  readonly sessionExpired?: boolean
}

export const custodyStamps = (
  c: CustodyShorthand,
): Pick<LiveRoleDenialExchange, 'hostOrder' | 'session'> => ({
  hostOrder:
    c.factLogSeq === undefined
      ? { kind: 'unsequenced' }
      : { kind: 'fact_log', seq: c.factLogSeq },
  session: sessionReadingOf(c.sessionExpired ?? false, c.sessionGeneration ?? null),
})

export type SequentialDenialExchange = Omit<
  LiveRoleDenialExchange,
  'dispatchedAfter' | 'hostOrder' | 'session'
> &
  CustodyShorthand

const stamped = (l: LiveRoleDenialLedger, x: SequentialDenialExchange): LiveRoleDenialExchange => {
  const { factLogSeq, sessionGeneration, sessionExpired, ...exchange } = x
  return {
    ...exchange,
    // Every production feed stamps its host fact-log `seq` (an unstamped hop reads as a Phase-0 backfill in the
    // ledger's same-origin transcript): the sequential host's next completion is exactly the ledger's own next `seq`.
    ...custodyStamps({
      factLogSeq: factLogSeq ?? l.dispatchOrder() + 1,
      sessionGeneration,
      sessionExpired,
    }),
    dispatchedAfter: l.dispatchOrder(),
  }
}

export const recordSequential = (l: LiveRoleDenialLedger, x: SequentialDenialExchange): void =>
  l.recordExchange(stamped(l, x))

export const pairSequential = (
  l: LiveRoleDenialLedger,
  owner: SequentialDenialExchange,
  member: SequentialDenialExchange,
): boolean => l.recordPair(stamped(l, owner), stamped(l, member))
