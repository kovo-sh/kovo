/**
 * A JWT round's probe the broker forged itself (`user.fetch(url, { authMutation })`, `layer: verify`), read as what its
 * wire was: nobody's request with one forged token. The kernel judges the token's text, which the round never records, so
 * this view adds it for the settlement alone; the recorded exchange, and all the script reads, stay without it.
 */
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { hostHopOf } from './prove-host-hop.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/**
 * `ex` as the forged arm it is, or `null`: the broker changed no token on it, or its wire custody does not show exactly
 * that token as the only credential. A cookie or key of the persona beside it may be what the app accepted.
 */
export function derivedJwsArmOf(
  ex: RecordedProveExchange,
  fact: Pick<HostExchangeFact, 'wireAuthCustody'> | undefined,
): RecordedProveExchange | null {
  const jws = hostHopOf(ex)?.derivedJws
  const custody = fact?.wireAuthCustody
  if (!jws || !custody || custody.hostPersonaBinding.kind !== 'unbound') return null
  const { carrier, name } = jws.atom
  const [sole, ...others] = custody.wireCredentialAtoms
  if (sole === undefined || others.length > 0) return null
  if (sole.carrier !== carrier || sole.name !== name || sole.valueHmac !== jws.valueHmac)
    return null
  const [line, text] = jws.headerLine
  const own = Object.entries(ex.requestHeaders).filter(([k]) => k.trim().toLowerCase() !== line)
  return {
    ...ex,
    requestHeaders: Object.fromEntries([...own, [line, text]]),
    actorPersona: ANONYMOUS_PERSONA,
    actorTenant: null,
    actorRole: null,
  }
}

/** The round ledger with the forged arm's own view of its exchange (any other probe leaves the ledger unchanged). */
export const withDerivedJwsArm = <
  X extends {
    readonly exchangeId: string
    readonly wireAuthCustody: WireAuthCustodyPlane
  },
>(
  ledger: readonly X[],
  probe: RecordedProveExchange,
): readonly X[] =>
  hostHopOf(probe)?.derivedJws
    ? ledger.map(x =>
        x.exchangeId === probe.exchangeId
          ? { ...x, requestHeaders: probe.requestHeaders, actorPersona: probe.actorPersona }
          : x,
      )
    : ledger
