/**
 * Pre-wire principal-address vetoes of one broker hop (split from `persona-auth-custody.ts`), each judged for ANY
 * persona or none, on every transport the broker carries (`kovo.http`, `kovo.ws`, browser pages, cross-site pages):
 *  - Tier A lane isolation (`laneIsolationDenial`): an `admin_mutation` write naming an ACTIVE prove lease's attested
 *    own principal id;
 *  - the session-ending shield (`sessionEndingSharedPrincipalDenial`): while a temporal-revocation round of the run is
 *    open, a write naming a protected shared persona's attested own principal id (the round's revocation would disable,
 *    demote or re-key an account every other round rides);
 *  - the persona's own-session vetoes (`ownSessionVeto`): the self-brick quarantine and the own-principal mutation veto;
 *  - the degraded-account fence (`persona-degraded-fence.ts`).
 * Every one of them protects a LIVE account, so a hop dialed into a lab fork passes them all.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'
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

/** Which pre-wire custody shield refused a hop: the `reasonCode` of its `BrokerDenied`, on every transport. */
export type CustodyDenialCode =
  | 'self_brick_quarantined'
  | 'shared_route_quarantined'
  | 'own_principal_mutation'
  | 'lane_isolation'
  | 'session_ending_shared_principal'
  | 'persona_degraded'

/** A custody refusal; `message` is a host-authored, secret-free diagnostic the agent may read verbatim. */
export interface CustodyDenial {
  readonly code: CustodyDenialCode
  readonly message: string
}

const CUSTODY_DENIAL_CODES: Readonly<Record<CustodyDenialCode, true>> = {
  self_brick_quarantined: true,
  shared_route_quarantined: true,
  own_principal_mutation: true,
  lane_isolation: true,
  session_ending_shared_principal: true,
  persona_degraded: true,
}

/** Whether a broker `reasonCode` names a custody shield. */
export const isCustodyDenialCode = (code: string | undefined): code is CustodyDenialCode =>
  code !== undefined && Object.hasOwn(CUSTODY_DENIAL_CODES, code)

/** `message` refused under `code` (`null` = admitted); a route key's `\0` separators read as spaces. */
const denialOf = (code: CustodyDenialCode, message: string | null): CustodyDenial | null =>
  message === null ? null : { code, message: message.replaceAll('\0', ' ') }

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
  const at = custody.selfPrincipals.sharedPrincipalAddressedBy(runKey, pathname, sharedHandles)
  return at.kind === 'addressed'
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
function ownSessionVeto(
  custody: OwnSessionCustody,
  routes: Pick<PersonaDeathAttribution, 'sharedRouteDenial'>,
  hop: Pick<CustodyPreWireHop, 'runKey' | 'isolated' | 'method' | 'template' | 'pathname'> & {
    readonly handle: string
  },
  req: CustodyPreWireRequest,
): CustodyDenial | null {
  const { runKey, handle, method, pathname } = hop
  const optIn = req.allowSessionDestructive === true
  if (!hop.isolated && !optIn) {
    const brickKey = personaSessionKeeperKey(runKey, handle, null)
    const brick =
      denialOf(
        'self_brick_quarantined',
        custody.selfBrickDenial(brickKey, method, hop.template),
      ) ??
      denialOf(
        'shared_route_quarantined',
        routes.sharedRouteDenial(runKey, method, hop.template),
      )
    if (brick) return brick
  }
  if (optIn || req.authMutation) return null
  return denialOf(
    'own_principal_mutation',
    custody.selfPrincipals.ownPrincipalMutationDenial(runKey, handle, method, pathname) ??
      custody.isolatedPrincipals.ownPrincipalMutationDenial(runKey, handle, method, pathname),
  )
}

/** The first principal-address veto of `hop` (`null` = admitted); the ledgers are read only by a write that needs them. */
function principalAddressVeto(
  custody: PrincipalVetoCustody,
  hop: Pick<CustodyPreWireHop, 'runKey' | 'lane' | 'method' | 'origin' | 'pathname'>,
): CustodyDenial | null {
  const { runKey, method, pathname } = hop
  const addressed = () => principalAddressedBy(custody, runKey, pathname)
  const active = () => custody.leases.activeProofHandles(runKey, hop.origin)
  const protectedHandles = custody.leases.sessionEndingShared(runKey)
  // Only a shared persona the open round protects (a round-provisioned pool user attested there stays revocable).
  const shared = () =>
    custody.selfPrincipals.sharedPrincipalAddressedBy(runKey, pathname, protectedHandles)
  return (
    denialOf('lane_isolation', laneIsolationDenial(hop, addressed, active)) ??
    denialOf(
      'session_ending_shared_principal',
      sessionEndingSharedPrincipalDenial(
        { sessionEndingRound: protectedHandles.size > 0, method, pathname },
        shared,
      ),
    )
  )
}

/**
 * The first custody shield refusing `hop` before the wire (`null` = admitted). `degraded` asks the account's degraded
 * fence and may claim its half-open slot, so only a live hop every veto admitted reaches it.
 */
export function custodyDenialOf(
  custody: OwnSessionCustody,
  routes: Pick<PersonaDeathAttribution, 'sharedRouteDenial'>,
  hop: CustodyPreWireHop,
  req: CustodyPreWireRequest,
  degraded: (handle: string) => string | null,
): CustodyDenial | null {
  const universe: EgressUniverse = hop.universe
  switch (universe.kind) {
    case 'fork':
      return null
    case 'canonical': {
      const { handle } = hop
      const addressed = principalAddressVeto(custody, hop)
      if (addressed !== null || handle === null) return addressed
      return (
        ownSessionVeto(custody, routes, { ...hop, handle }, req) ??
        denialOf('persona_degraded', degraded(handle))
      )
    }
    default:
      return assertNever(universe, 'EgressUniverse')
  }
}
