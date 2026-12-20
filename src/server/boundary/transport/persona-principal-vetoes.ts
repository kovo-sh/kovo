/**
 * Pre-wire principal-address vetoes of one broker hop (split from `persona-auth-custody.ts`), each judged for ANY
 * persona or none, on every transport the broker carries (`kovo.http`, `kovo.ws`, browser pages, cross-site pages):
 *  - Tier A lane isolation (`laneIsolationDenial`): an `admin_mutation` write naming an ACTIVE prove lease's attested
 *    own principal id;
 *  - the session-ending shield (`sessionEndingSharedPrincipalDenial`): while a temporal-revocation round of the run is
 *    open, a write naming a protected shared persona's attested own principal id (the round's revocation would disable,
 *    demote or re-key an account every other round rides);
 *  - the persona's own-session vetoes (`ownSessionVeto`): the self-brick quarantine and the own-principal mutation veto.
 */
import {
  type SharedPrincipalAddress,
  UNADDRESSED_SHARED_PRINCIPAL,
} from './broker-session-generations.ts'
import type { IsolatedSelfPrincipalLedger } from './isolated-self-principal.ts'
import type { CustodyPreWireHop, CustodyPreWireRequest } from './persona-auth-custody-types.ts'
import type { PersonaDeathAttribution } from './persona-death-attribution.ts'
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'
import {
  laneIsolationDenial,
  type PersonaLeaseRegistry,
  principalAddressedBy,
  sessionEndingSharedPrincipalDenial,
} from './persona-round-lease.ts'
import type { PersonaSelfPrincipalLedger } from './persona-self-principal.ts'

/** The run custody the vetoes read: both self-principal ledgers and the lease registry. */
interface PrincipalVetoCustody {
  readonly selfPrincipals: Pick<
    PersonaSelfPrincipalLedger,
    'sharedPrincipalAddressedBy' | 'ownPrincipalMutationDenial'
  >
  readonly isolatedPrincipals: Pick<
    IsolatedSelfPrincipalLedger,
    'principalAddressedBy' | 'ownPrincipalMutationDenial'
  >
  readonly leases: Pick<PersonaLeaseRegistry, 'activeProofHandles' | 'sessionEndingShared'>
}

/**
 * Whether `pathname` names the attested own principal id of a persona in `sharedHandles` (run `runKey`): the read-only
 * lookup the prove host's temporal settlement asks (`ProveSessionEndingRoundPort.addressesSharedPrincipal`).
 */
export function sharedPrincipalAddressedAmong(
  custody: Pick<PrincipalVetoCustody, 'selfPrincipals'>,
  runKey: string,
  pathname: string,
  sharedHandles: ReadonlySet<string>,
): boolean {
  const at = custody.selfPrincipals.sharedPrincipalAddressedBy(runKey, pathname)
  return at.kind === 'addressed' && sharedHandles.has(at.handle)
}

/** The persona's self-brick quarantine (`PersonaAuthCustody.selfBrickDenial`) beside both self-principal ledgers. */
interface OwnSessionCustody extends PrincipalVetoCustody {
  selfBrickDenial(personaKey: string | null, method: string, template: string): string | null
}

/**
 * The own-session vetoes of `handle`'s hop: a shared session replaying a mutation that bricked it (or killed a shared
 * session of the run) is quarantined; EVERY session of the account (an isolated login deactivating / re-keying its own
 * account kills the shared persona too) is refused a write naming its own attested principal, unless the caller opted
 * in (`allowSessionDestructive`) or probes a mutated credential (`authMutation`). `null` = admitted.
 */
export function ownSessionVeto(
  custody: OwnSessionCustody,
  routes: Pick<PersonaDeathAttribution, 'sharedRouteDenial'>,
  hop: Pick<CustodyPreWireHop, 'runKey' | 'isolated' | 'method' | 'template' | 'pathname'> & {
    readonly handle: string
  },
  req: CustodyPreWireRequest,
): string | null {
  const { runKey, handle, method, pathname } = hop
  const optIn = req.allowSessionDestructive === true
  if (!hop.isolated && !optIn) {
    const brickKey = personaSessionKeeperKey(runKey, handle, null)
    const brick =
      custody.selfBrickDenial(brickKey, method, hop.template) ??
      routes.sharedRouteDenial(runKey, method, hop.template)
    if (brick) return brick
  }
  if (optIn || req.authMutation) return null
  return (
    custody.selfPrincipals.ownPrincipalMutationDenial(runKey, handle, method, pathname) ??
    custody.isolatedPrincipals.ownPrincipalMutationDenial(runKey, handle, method, pathname)
  )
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
