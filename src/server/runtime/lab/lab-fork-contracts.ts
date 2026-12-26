/**
 * Runtime contracts of the lab fork pool (`layer: runtime`). One pool serves many runs, and its queue boots for any of
 * them from whichever caller's event woke it, so every check reports into the owning run's scope: the scope its first
 * caller ran under ({@link RunLife.contracts}), never the ambient one.
 */
import {
  defineContract,
  invariant,
  maskedFact,
  post,
  tokenFact,
  withContractScope,
  withoutContractScope,
} from '../../core/contracts/index.ts'
import type { ContractScope } from '../../core/contracts/index.ts'
import type {
  StandingUnforkableReason,
  TransientForkFaultReason,
} from '../../core/ports/target-forkability.ts'

const UNIVERSE_TUPLE_ALIGNED = defineContract(
  'runtime.lab_fork.universe_tuple_aligned',
  'hard_abort',
)
const LEASE_REAP_CONSERVATION = defineContract(
  'runtime.lab_fork.lease_reap_conservation',
  'hard_abort',
)
const STANDING_REFUSAL_NON_RETRY = defineContract(
  'runtime.lab_fork.standing_refusal_non_retry',
  'diagnostic',
)
const PEERS_UNATTESTED_REFUSAL = defineContract(
  'runtime.lab_fork.peers_unattested_refusal',
  'diagnostic',
)
const PEERS_UNATTESTED = 'fork_peers_unattested' satisfies TransientForkFaultReason

/** Run `work` under the owning run's `scope` (`null`: that run has none). */
export function inRunContracts<T>(scope: ContractScope | null, work: () => T): T {
  return scope === null ? withoutContractScope(work) : withContractScope(scope, work)
}

/** Every live server has exactly one clone in a fork's universe tuple. */
export function checkUniverseTupleAligned(live: number, forks: number): void {
  invariant(UNIVERSE_TUPLE_ALIGNED, live === forks, { live, forks })
}

/** A torn-down run owns no fork any more: each one is gone, or retained for a later reap. */
export function checkLeasesReaped(unaccounted: number, scope: ContractScope | null): void {
  post(LEASE_REAP_CONSERVATION, unaccounted === 0, { unaccounted }, scope)
}

/**
 * A stack whose "no database" is settled is never discovered again while its observed topology stays the same:
 * `settled` is the topology the last answer was kept for, `discovered` the one just looked through (`null`: unobserved).
 */
export function checkSettledStackNotRediscovered(
  settled: string | undefined,
  discovered: string | null,
): void {
  invariant(STANDING_REFUSAL_NON_RETRY, discovered === null || settled !== discovered, {
    observed: discovered !== null,
  })
}

/**
 * A refused checkout was not refused for peers the host could not attest. The target's own topology can cause that, so
 * each such refusal is only recorded: the checkout still fails closed on its own. `detail` is on record as its length
 * (`null`: the lab gave none); its redacted text is in the refusal the run events carry.
 */
export function checkPeersAttested(
  reason: StandingUnforkableReason | TransientForkFaultReason,
  detail: string | undefined,
): void {
  invariant(PEERS_UNATTESTED_REFUSAL, reason !== PEERS_UNATTESTED, {
    reason: tokenFact([PEERS_UNATTESTED], reason),
    detail: detail === undefined ? null : maskedFact(detail),
  })
}
