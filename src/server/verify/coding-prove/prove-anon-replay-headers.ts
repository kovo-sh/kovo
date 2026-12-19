/**
 * The prove host's one path to a credential-free replay of a recorded probe's headers (anonymous controls, owner
 * read-backs, the lower-tier `compute_expr` replay): the probe's broker-recorded host fact plus the vault's routing
 * attestation for the probe's actor (`CodingProvePersonaInfo.routingHeaders`) feed `attestedAnonReplayHeaders`.
 */
import {
  attestedAnonReplayHeaders,
  preWireAnonReplayHeaders,
  type AttestedAnonReplayHeaders,
} from '../../boundary/transport/broker-request-send.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { RawCallerHeaders } from '../../core/http/header-planes.ts'
import { AUTH_OR_BYPASS_HEADER_RE } from '../../proof-kernel/reflection.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'

/** A recorded probe: its fact-log exchange id, actor persona, and script request headers (absent reads as empty). */
export interface ReplayableProbe {
  readonly exchangeId: string
  readonly actorPersona: string
  readonly requestHeaders: HeaderBag
}

/** The probe's headers minus credentials, keeping only the actor's vault-attested routing headers. */
export function probeAnonReplayHeaders(
  core: ProveHostCore,
  probe: ReplayableProbe,
): AttestedAnonReplayHeaders {
  const fact = evidenceFactLog(core.evidence)?.getExchange(probe.exchangeId)
  const routing = personaInfoOf(core, probe.actorPersona).routingHeaders
  return attestedAnonReplayHeaders(probe.requestHeaders, fact, AUTH_OR_BYPASS_HEADER_RE, routing)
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
