/**
 * Per-hop account custody inputs (`broker-exchange-stages.ts` `hopAccountCustody`): the run's shared persona and
 * round-isolated self-principal ledgers plus the isolated login generations cached under the hop's round session key.
 */
import type { IsolatedSessionCache } from '../../broker-session-isolation.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { NamedSecret } from '../../redact.ts'
import type { Grant } from './broker.ts'
import type { AccountCustody, SessionGeneration } from './broker-session-generations.ts'
import { personaHopAccountCustody } from './isolated-login-provenance.ts'
import type { PersonaAuthCustody } from './persona-auth-custody.ts'
import { type SessionEndRequest, unboundRequestAccountCustody } from './session-end-carriers.ts'

/** One hop's custody view: who it rides, where, and every host-custody credential value of its run. */
export interface HopCustodyView {
  readonly runKey: string
  readonly isolatedKey: string | null
  readonly personaHandle: string
  readonly sessionHeaders: HeaderBag | undefined
  readonly origin: string
  readonly pathname: string
  readonly hostCustody: readonly NamedSecret[]
}

/**
 * Account custody of a hop: persona-carrying hops resolve their isolated generation, the shared personas' attested own
 * ids, the round's isolated-attested own ids and the round's other personas' generations; an unbound hop is
 * round-owned, carrying whether its path names a shared or isolated-attested own principal id.
 */
export function brokerHopAccountCustody(
  deps: {
    readonly isolatedSessions: IsolatedSessionCache
    readonly authCustody: PersonaAuthCustody
  },
  grant: Grant,
  hop: HopCustodyView,
  request: SessionEndRequest,
  carriesPersona: boolean,
): AccountCustody {
  const { runKey, isolatedKey, personaHandle, origin } = hop
  const { isolatedSessions, authCustody } = deps
  if (!carriesPersona) {
    const shared = authCustody.selfPrincipals.sharedPrincipalAddressedBy(runKey, hop.pathname)
    const address =
      shared.kind === 'addressed'
        ? shared
        : authCustody.isolatedPrincipals.principalAddressedBy(runKey, hop.pathname)
    return unboundRequestAccountCustody(request, hop.hostCustody, address)
  }
  const generationOf = (handle: string): SessionGeneration | null =>
    isolatedKey && handle
      ? isolatedSessions.generationOf(runKey, isolatedKey, handle, origin)
      : null
  return personaHopAccountCustody({
    generation: generationOf(personaHandle),
    ...{ personaHandle, sessionHeaders: hop.sessionHeaders, hostCustody: hop.hostCustody },
    sharedPrincipalIds: authCustody.selfPrincipals.attestedPrincipalIds(runKey),
    roundPrincipalIds: isolatedKey
      ? authCustody.isolatedPrincipals.roundPrincipalIds(runKey, isolatedKey)
      : new Set(),
    roundGenerations: [...(grant.personas?.keys() ?? [])]
      .filter(handle => handle !== personaHandle)
      .flatMap(handle => generationOf(handle) ?? []),
  })
}
