/**
 * C104a Edge E3: carrier projection of a host-signed-in persona. An `external_flow` whose captured credential is a
 * cookie-less carrier (a bearer token / API key header, the flow's jar never set a cookie) projects to a
 * `carrier_isolated` ride: its sends carry ONLY the captured carrier headers on a fresh jar of their own (no flow or
 * vault cookie, and any script-supplied `Cookie` header dropped), attributed to the persona that owns the carrier and
 * the ledger exchange that issued it, with broker auto re-auth disabled (a re-minted session would mask the carrier's
 * own wire verdict). A flow that set cookies, or captured none / a `Cookie` header itself, keeps its `anonymous_jar`
 * ride on the flow jar unchanged.
 */
import type { HostPersonaRide } from './prove-host-persona-sessions.ts'

/** Live counter (Edge E3): one host persona was projected onto a carrier-isolated ride. */
export const PERSONA_RIDE_CARRIER_ISOLATED_COUNTER = 'coding_prove.persona_ride.carrier_isolated'

/** What the handshake ledger observed on one flow jar: its last recorded hop and whether any response set a cookie. */
export interface FlowJarObservation {
  readonly lastExchangeId: string
  readonly cookiesSet: boolean
}

export interface PersonaCarrierInput {
  readonly persona: string
  readonly flowJarKey: string
  /** Lower-case header name -> captured credential value. */
  readonly flowHeaders: ReadonlyMap<string, string>
  /** `undefined` = the ledger recorded no hop on the flow jar (no issuance exchange to cite). */
  readonly observed: FlowJarObservation | undefined
  readonly onCounter: (name: string) => void
}

/** The ride a host persona registers with, and the jar its sends ride. */
export interface PersonaCarrierProjection {
  readonly rides: HostPersonaRide
  readonly jarKey: string
}

/** The jar key of a carrier-isolated persona: never the flow jar (whatever it may later accumulate). */
const carrierJarKeyOf = (flowJarKey: string): string => `${flowJarKey}:carrier`

export function projectPersonaCarrier(input: PersonaCarrierInput): PersonaCarrierProjection {
  const { flowHeaders, observed } = input
  const cookieLessCarrier =
    flowHeaders.size > 0 &&
    !flowHeaders.has('cookie') &&
    observed !== undefined &&
    !observed.cookiesSet
  if (!cookieLessCarrier) return { rides: { kind: 'anonymous_jar' }, jarKey: input.flowJarKey }
  input.onCounter(PERSONA_RIDE_CARRIER_ISOLATED_COUNTER)
  return {
    rides: {
      kind: 'carrier_isolated',
      ownerPersona: input.persona,
      issuanceExchangeId: observed.lastExchangeId,
      autoReauth: 'disabled',
    },
    jarKey: carrierJarKeyOf(input.flowJarKey),
  }
}

/** Whether a host persona ride lets the broker transparently re-authenticate a 401 (exhaustive over ride kinds). */
export function rideAutoReauth(ride: HostPersonaRide): 'broker' | 'disabled' {
  switch (ride.kind) {
    case 'anonymous_jar':
    case 'vault_persona':
      return 'broker'
    case 'carrier_isolated':
      return ride.autoReauth
    default:
      return assertNeverRide(ride)
  }
}

function assertNeverRide(ride: never): never {
  throw new TypeError(`unhandled host persona ride: ${JSON.stringify(ride)}`)
}
