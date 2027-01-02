/** Round universes a unit test needs, each reached by the events that lead a round there. */
import {
  copyDialOf,
  forkHopDialOf,
  newRoundForkLedger,
  type RoundForkLedger,
} from '../../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  NO_ROLE_DENIAL_WITNESSES,
  type ProveForkUniverse,
  type ProveRoleWitnessPort,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { OriginStateEpochLedger } from '../../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
import { NO_FORK_SENSORS, OWN_BOOT } from './fork-db-ports.ts'
import { On } from '../../src/server/verify/coding-prove/prove-round-universe-machine.ts'

/** A proof round the host put on `fork` with its first hop. */
export function proofForkLedger(
  fork: ProveForkUniverse,
  targetOrigin: string,
  s0Epoch: string | null = null,
  installedAt = 0,
  witnesses: ProveRoleWitnessPort = NO_ROLE_DENIAL_WITNESSES,
) {
  const ledger = newRoundForkLedger({ kind: 'fork_on_first_hop' })
  const checkout = Promise.resolve({ kind: 'forked', fork, s0Epoch } as const)
  ledger.send(On.CheckoutStarted({ checkout }))
  ledger.send(
    On.ProofForkInstalled({
      ...{ entry: 'auto', fork, installedAt, peers: fork.oobPeers },
      dial: forkHopDialOf('probe', fork, targetOrigin, s0Epoch),
      roles: { witnesses, close: () => undefined },
      epochs: new OriginStateEpochLedger(() => undefined),
    }),
  )
  return ledger
}

/** {@link proofForkLedger}, its script over and the host settling. */
export const settlingForkLedger = (...args: Parameters<typeof proofForkLedger>) => {
  const ledger = proofForkLedger(...args)
  ledger.send(On.SettlementStarted())
  return ledger
}

/** The next twin copy of a round's scope, which opens with the first one. */
export function enterScopeCopy(
  ledger: RoundForkLedger,
  forkId: string,
  fsSentinel: ProveForkUniverse['fsSentinel'],
): void {
  if (ledger.universe.kind === 'uncommitted') ledger.send(On.ScopeOpened())
  const copy = { forkId, origin: 'http://127.0.0.1:2', entropy: OWN_BOOT, fsSentinel }
  const dial = copyDialOf('twin_sibling', copy, 'http://127.0.0.1:1', null)
  ledger.send(On.ScopeDialed({ dial, peers: NO_FORK_SENSORS.oobPeers }))
}
