/**
 * Whose callbacks a proof round may take for its target's (`layer: verify`, pure). A round on the live target keeps the
 * run's own scope. A round on a fork admits that fork's own attested containers and no other: never the live target's,
 * nor another fork's, so no foreign callback ever answers for a forked exchange.
 */
import type { ForkOobPeers } from '../../../core/ports/fork-oob-peers.ts'
import { assertNever } from '../../../run-status.ts'
import type { RoundForkLedger } from '../prove-fork-round-ledger.ts'
import type { ProveOobCustodyPort } from '../prove-host-ports.ts'
import type { RoundUniverseState } from '../prove-round-universe-machine.ts'
import type { OobTargetScope } from './custody-snapshot.ts'

const NO_CONTAINERS: ReadonlySet<string> = new Set()

/**
 * Whether a callback from a fork with these `peers` can be credited at all. A `direct` target names no container, so its
 * callbacks are admitted by their run-bound token; a lab fork's are only when the host attested its containers.
 */
export const creditsForkCallbacks = (live: OobTargetScope, peers: ForkOobPeers): boolean =>
  live.kind === 'direct' || peers.kind === 'attested'

/** The scope of a round whose wire ran on a fork with these `peers`, given the run's own (live) scope. */
function forkScopeOf(live: OobTargetScope, peers: RoundUniverseState['peers']): OobTargetScope {
  const containers = peers.kind === 'attested' ? peers.containerIds : NO_CONTAINERS
  switch (live.kind) {
    case 'lab':
      return { ...live, targetContainers: () => containers }
    case 'direct':
      // Attested peers mean the fork's egress passes a sink that names its senders, so the round holds it to them.
      return peers.kind === 'attested'
        ? { kind: 'lab', origins: new Set(), targetContainers: () => containers, relay: 'bound' }
        : live
    default:
      return assertNever(live, 'OobTargetScope')
  }
}

/** The target scope of a proof round in `universe`, given the run's own (live) scope. */
export function roundTargetScopeOf(
  live: OobTargetScope,
  universe: RoundUniverseState,
): OobTargetScope {
  switch (universe.kind) {
    case 'uncommitted':
    case 'live':
    case 'twins_live':
      return live
    case 'prove_auto_fork':
    case 'fork_settling':
    case 'fork_scope':
    case 'explore_fork':
    case 'fork_spent':
      return forkScopeOf(live, universe.peers)
    default:
      return assertNever(universe, 'RoundUniverseState')
  }
}

/** The run's OOB custody as the round settles on it: every read is scoped to the universe the round's wire ran in. */
export function roundOobPortOf(
  port: ProveOobCustodyPort,
  { universe }: Pick<RoundForkLedger, 'universe'>,
): ProveOobCustodyPort {
  if (port.kind === 'unavailable') return port
  const targetScope = roundTargetScopeOf(port.targetScope, universe)
  return {
    ...port,
    targetScope,
    snapshot: (roundTokens, facts) => ({ ...port.snapshot(roundTokens, facts), targetScope }),
  }
}
