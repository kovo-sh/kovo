/**
 * Pre-wire principal-address vetoes of one broker hop (split from `persona-auth-custody.ts`), each judged for ANY
 * persona or none, on every transport the broker carries (`kovo.http`, `kovo.ws`, browser pages, cross-site pages):
 *  - Tier A lane isolation (`laneIsolationDenial`): an `admin_mutation` write naming an ACTIVE prove lease's attested
 *    own principal id;
 *  - the session-ending shield (`sessionEndingSharedPrincipalDenial`): while a temporal-revocation round of the run is
 *    open, a write naming a protected shared persona's attested own principal id (the round's revocation would disable,
 *    demote or re-key an account every other round rides).
 */
import {
  type SharedPrincipalAddress,
  UNADDRESSED_SHARED_PRINCIPAL,
} from './broker-session-generations.ts'
import type { IsolatedSelfPrincipalLedger } from './isolated-self-principal.ts'
import type { CustodyPreWireHop } from './persona-auth-custody-types.ts'
import {
  laneIsolationDenial,
  type PersonaLeaseRegistry,
  principalAddressedBy,
  sessionEndingSharedPrincipalDenial,
} from './persona-round-lease.ts'
import type { PersonaSelfPrincipalLedger } from './persona-self-principal.ts'

/** The run custody the vetoes read: both self-principal ledgers and the lease registry. */
interface PrincipalVetoCustody {
  readonly selfPrincipals: Pick<PersonaSelfPrincipalLedger, 'sharedPrincipalAddressedBy'>
  readonly isolatedPrincipals: Pick<IsolatedSelfPrincipalLedger, 'principalAddressedBy'>
  readonly leases: Pick<PersonaLeaseRegistry, 'activeProofHandles' | 'sessionEndingShared'>
}

/** The first principal-address veto of `hop` (`null` = admitted); the ledgers are read only by a write that needs them. */
export function principalAddressVeto(
  custody: PrincipalVetoCustody,
  hop: Pick<CustodyPreWireHop, 'runKey' | 'lane' | 'method' | 'origin' | 'pathname'>,
): string | null {
  const { runKey, method, pathname } = hop
  const addressed = () => principalAddressedBy(custody, runKey, pathname)
  const active = () => custody.leases.activeProofHandles(runKey, hop.origin)
  const protectedHandles = custody.leases.sessionEndingShared(runKey)
  // Only a shared persona the open round protects (a round-provisioned pool user attested there stays revocable).
  const shared = (): SharedPrincipalAddress => {
    const at = custody.selfPrincipals.sharedPrincipalAddressedBy(runKey, pathname)
    return at.kind === 'addressed' && protectedHandles.has(at.handle)
      ? at
      : UNADDRESSED_SHARED_PRINCIPAL
  }
  return (
    laneIsolationDenial(hop, addressed, active) ??
    sessionEndingSharedPrincipalDenial(
      { sessionEndingRound: protectedHandles.size > 0, method, pathname },
      shared,
    )
  )
}
