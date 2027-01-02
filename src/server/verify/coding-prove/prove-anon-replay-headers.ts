/**
 * The prove host's one path to a credential-free replay of a recorded probe's headers (anonymous controls, owner
 * read-backs, the lower-tier `compute_expr` replay): the probe's broker-recorded host fact plus the vault's routing
 * attestation for the probe's actor (`CodingProvePersonaInfo.routingHeaders`) feed `attestedAnonReplayHeaders`.
 * Every host replay then carries the probe's recorded wire `Accept` / `Accept-Language` lines
 * ({@link alignProbeNegotiation}, COUNCIL-ARM-IDENTITY W0-NEG), the plane the kernel's `negotiationPlanesBind` binds.
 */
import {
  attestedAnonReplayHeaders,
  declaredReplayRouting,
  preWireAnonReplayHeaders,
  withRecordedNegotiation,
  type AttestedAnonReplayHeaders,
} from '../../boundary/transport/broker-request-send.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { RawCallerHeaders } from '../../core/http/header-planes.ts'
import {
  isProactiveNegotiationHeader,
  negotiationPlanesBind,
} from '../../kernel/support/negotiation-binding.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import {
  type CodingProvePersonaInfo,
  personaInfoOf,
  type ProveHostCore,
} from './prove-host-core.ts'
import type { HopRide } from './prove-auth-jar-account.ts'
import type { HostPersonaRide } from './prove-host-persona-sessions.ts'
import { evidenceFactLog } from './prove-host-ports.ts'

/** A recorded probe: its fact-log exchange id, actor persona, and script request headers (absent reads as empty). */
export interface ReplayableProbe {
  readonly exchangeId: string
  readonly actorPersona: string
  readonly requestHeaders: HeaderBag
}

/**
 * The probe's headers minus credentials, keeping only the actor's vault-attested routing headers, with the probe's
 * recorded wire negotiation ({@link alignProbeNegotiation}).
 */
export function probeAnonReplayHeaders(
  core: ProveHostCore,
  probe: ReplayableProbe,
): AttestedAnonReplayHeaders {
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const routing = personaInfoOf(core, probe.actorPersona).routingHeaders
  const replay = attestedAnonReplayHeaders(
    probe.requestHeaders,
    fact,
    AUTH_OR_BYPASS_HEADER_RE,
    routing,
  )
  return { ...replay, headers: alignProbeNegotiation(core, replay.headers, probe) }
}

/**
 * A host control's `headers` carrying `probe`'s recorded wire `Accept` / `Accept-Language` lines in place of its own
 * (`withRecordedNegotiation` over the kernel's proactive negotiation grammar): the probe's broker-recorded host fact
 * when the fact log holds it, else its round-recorded request headers. Counts whether the aligned control binds the
 * probe under the kernel's `negotiationPlanesBind` (`coding_prove.control.negotiation_aligned`, else
 * `coding_prove.control.negotiation_unbound.<reason>`: a repeated recorded header name never binds).
 */
export function alignProbeNegotiation(
  core: ProveHostCore,
  headers: HeaderBag,
  probe: ReplayableProbe,
): RawCallerHeaders {
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const recorded = fact?.requestHeaders ?? probe.requestHeaders
  const aligned = withRecordedNegotiation(headers, recorded, isProactiveNegotiationHeader)
  const bound = negotiationPlanesBind(Object.entries(aligned), Object.entries(recorded ?? {}))
  core.onCounter?.(
    bound.ok
      ? 'coding_prove.control.negotiation_aligned'
      : `coding_prove.control.negotiation_unbound.${bound.reason}`,
  )
  return aligned
}

/**
 * Script headers with no broker fact (pre-wire): the static credential / hop-by-hop strip, plus the actor's vault-declared
 * routing headers, which the broker would put on the actor's own wire and a routing target rejects every request without.
 * Returns the frozen caller plane the control is sent as (never a mutable bag a later stage could re-credential).
 */
export function scriptAnonReplayHeaders(
  core: ProveHostCore,
  actorPersona: string,
  headers: HeaderBag,
): RawCallerHeaders {
  const routing = personaInfoOf(core, actorPersona).routingHeaders
  return preWireAnonReplayHeaders(headers, AUTH_OR_BYPASS_HEADER_RE, routing)
}

function assertNever(value: never): never {
  throw new TypeError(`unhandled host persona ride: ${JSON.stringify(value)}`)
}

/** Whether the broker lays a configured persona's own frame, routing headers included, under a host sign-in's hops. */
function ridesVaultFrame(ride: HostPersonaRide): boolean {
  switch (ride.kind) {
    case 'vault_persona':
      return true
    case 'anonymous_jar':
    case 'carrier_isolated':
      return false
    default:
      return assertNever(ride)
  }
}

/** Whether a hop as `persona` leaves as the anonymous principal, so no vault frame routes it. */
function ridesNoVaultFrame(core: ProveHostCore, persona: string, ride: HopRide): boolean {
  if (ride.kind === 'jar' || !personaInfoOf(core, persona).authenticated) return true
  const slot = core.hostPersonaSessions.get(persona)
  return slot?.kind === 'registered' && !ridesVaultFrame(slot.rides)
}

/**
 * {@link anonTargetRoutingHeaders} of the run's configured personas for one host-sent URL. Host sign-ins (`loginAs`,
 * `kovo.jar()` accounts) declare no routing of their own, so they never count as a persona that lacks a header. Empty on
 * any origin but the target's: an IdP is no party to the target's routing.
 */
export function targetRoutingHeaders(
  core: ProveHostCore,
  url: string,
  scriptHeaderNames: Iterable<string>,
): ReadonlyMap<string, string> {
  if (!URL.canParse(url, core.targetOrigin)) return new Map()
  if (new URL(url, core.targetOrigin).origin !== core.targetOrigin) return new Map()
  const configured = [...core.personaMap.values()].filter(p => !core.hostPersonaSessions.has(p.id))
  return anonTargetRoutingHeaders(configured, scriptHeaderNames)
}

/** {@link targetRoutingHeaders} of a prepared hop: empty when the broker's own persona frame routes it. */
export const hopRoutingHeaders = (
  core: ProveHostCore,
  persona: string,
  ride: HopRide,
  url: string,
  scriptHeaderNames: Iterable<string>,
): ReadonlyMap<string, string> =>
  ridesNoVaultFrame(core, persona, ride)
    ? targetRoutingHeaders(core, url, scriptHeaderNames)
    : new Map()

/**
 * The target-wide routing headers an unauthenticated hop (`kovo.users.anon`, `kovo.jar()`) carries: each vault-declared
 * routing header (`declared_routing`, replay-eligible) that EVERY configured authenticated persona declares at the SAME
 * value, i.e. a shared platform / tenant selector the target answers `400` without. A name the personas disagree on (or
 * one persona lacks) selects one tenant, which an anonymous request does not have: it is never forwarded (the script
 * sends it explicitly). A header name the script set itself (any case) always wins. Lowercased name -> declared value.
 */
export function anonTargetRoutingHeaders(
  configured: Iterable<CodingProvePersonaInfo>,
  scriptHeaderNames: Iterable<string>,
): ReadonlyMap<string, string> {
  const personas = [...configured].filter(
    p => p.authenticated && p.lifecycle !== 'round_owned_disposable',
  )
  const [first, ...rest] = personas.map(p => declaredReplayRouting(p.routingHeaders))
  if (first === undefined) return new Map()
  const scriptNames = new Set([...scriptHeaderNames].map(k => k.toLowerCase()))
  return new Map(
    [...first].filter(
      ([name, value]) => !scriptNames.has(name) && rest.every(r => r.get(name) === value),
    ),
  )
}
