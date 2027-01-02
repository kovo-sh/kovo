/**
 * The ONE translation of a retest's script request into the broker's request, for both retest senders (Verify-Fix and
 * the patch trial). Each field the prove host stamps on a hop is sent, refused or left out by name here, so a new one
 * does not compile until somebody decides: a field lost in silence can make the app refuse the hop, and that refusal
 * reads as a repaired bug.
 */
import { httpMethods, type HttpMethod } from '../../../domain.ts'
import { brokerAntiForgeryFields } from '../../boundary/transport/broker-anti-forgery-fields.ts'
import { hostCookieCustodyBrokerFields } from '../../boundary/transport/broker-host-cookie-custody.ts'
import type { Grant } from '../../boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../../boundary/transport/broker-types.ts'
import { brokerBodyFields } from '../../boundary/transport/broker-wire-body.ts'
import { brokerRoundIdOf, roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import { asRawCallerHeaders } from '../../core/http/header-planes.ts'
import { requireCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ProveHopRequest } from '../../core/ports/kovo-scan-runtime-http.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../coding-prove/persona-aliases.ts'

/**
 * Left out on purpose. A retest sends every hop alone (`followRedirects`), holds no quiet window on its broker
 * (`leaseToken`), runs for no swarm worker (`caller`) and lists no routes (`routeStamp`).
 */
type LeftOut = 'followRedirects' | 'leaseToken' | 'caller' | 'routeStamp'

function wireMethod(raw: string): HttpMethod {
  const upper = raw.trim().toUpperCase()
  const method = httpMethods.find(m => m === upper)
  if (!method) throw new TypeError(`prove retest: unsupported HTTP method ${raw}`)
  return method
}

/** A hop of `persona` (an alias of the anonymous one sends no credentials); any other name must be on the grant. */
export function retestBrokerRequest(
  persona: string,
  req: ProveHopRequest,
  scope: {
    readonly grant: Pick<Grant, 'personas'>
    readonly runId: string | undefined
    readonly assignmentId: string | undefined
  },
): BrokerHttpRequest {
  const credentialed = scope.grant.personas?.has(persona) === true
  if (!credentialed && canonicalPersonaId(persona) !== ANONYMOUS_PERSONA)
    throw new Error(`prove retest: persona ${persona} is not configured on the retest grant`)
  const { method: rawMethod, url: rawUrl, headers, body, multipartParts, bodyBase64, ...host } = req
  const { session, round, csrf, hopCustody, hostCookieCustody, ...flags } = host
  const { disableAutoReauth, rawRateLimitProbe, discardResponseCookies, ...facts } = flags
  const { roundMints, hostVaultSecrets, execMints, ...unsendable } = facts
  const { skipOrigin, forkDial, ...leftOut } = unsendable
  // Every other field must be listed in `LeftOut`: a new one is a compile error on this line.
  void (leftOut satisfies {
    readonly [K in keyof typeof leftOut]: K extends LeftOut ? unknown : never
  })
  // The scan refuses `skipOrigin` too, and a retest has no lab copy: such a hop must not reach the real target instead.
  if (skipOrigin === true) throw new Error('prove retest: skipOrigin is not supported')
  if (forkDial !== undefined) throw new Error('prove retest: a retest has no lab copy to send to')
  const url = new URL(rawUrl)
  const origin = requireCanonicalOrigin(url.origin)
  const method = wireMethod(rawMethod)
  return {
    origin,
    method,
    pathAndQuery: `${url.pathname}${url.search}`,
    ...brokerAntiForgeryFields({
      ...{ origin, method, headers: asRawCallerHeaders(headers ?? {}), csrf },
      hasJar: credentialed || session !== undefined,
    }),
    ...brokerBodyFields({
      ...(body !== undefined ? { body } : {}),
      ...(multipartParts !== undefined ? { multipartParts } : {}),
      ...(bodyBase64 !== undefined ? { bodyBase64 } : {}),
    }),
    ...(credentialed ? { persona } : {}),
    ...(session !== undefined ? { session: roundSessionBrokerHandle(session) } : {}),
    ...(disableAutoReauth === true ? { disableAutoReauth: true } : {}),
    ...(rawRateLimitProbe === true ? { rawRateLimitProbe: true } : {}),
    ...(discardResponseCookies === true ? { discardResponseCookies: true } : {}),
    ...(roundMints !== undefined ? { roundMints } : {}),
    ...(hostVaultSecrets !== undefined ? { hostVaultSecrets } : {}),
    ...(execMints !== undefined ? { execMints } : {}),
    ...hostCookieCustodyBrokerFields(hostCookieCustody),
    followRedirects: false,
    // The round's own custody: the broker lets a host-minted challenge into an upload on a proof hop only.
    hopCustody,
    egress: { plane: 'retest_replay', roundId: brokerRoundIdOf(round) },
    ...(scope.runId ? { runId: scope.runId } : {}),
    ...(scope.assignmentId ? { assignmentId: scope.assignmentId } : {}),
  }
}
