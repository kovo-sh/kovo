/** Round universes a unit test needs, each reached by the events that lead a round there. */
import { forkHopDialOf } from '../../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { newRoundForkLedger } from '../../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  NO_ROLE_DENIAL_WITNESSES,
  type ProveForkUniverse,
  type ProveRoleWitnessPort,
} from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { OriginStateEpochLedger } from '../../src/server/verify/coding-prove/prove-origin-state-epoch.ts'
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
