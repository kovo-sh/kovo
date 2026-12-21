/**
 * Shared v9 broker-exchange custody helpers (layer `v9`).
 *
 * - `captureV9ExchangeCustody`: the single authoritative v9 broker-exchange custody capture. It records two planes:
 *   strict broker-observed custody metadata (`meta.brokerReqHeaders`, never overlaid) and the host-only causal TRACE
 *   plane fed to `core/ports/recorded-exchange.ts`. CA-W2 D2a: the trace plane keeps non-secret query params and caller headers
 *   verbatim. It does not take the heuristic broker `redact()` view, which turns token/sessionId/CSRF-style keys into
 *   literal `[redacted]` placeholders that the compiler would replay as-is. It scrubs only EXACT named secrets.
 * - `stripNamedSecrets`: exact named-secret scrub (no heuristic key/shape erasure).
 * - `decodeRecordedResponseJson`: record-time Next.js Server Action RSC Flight decode, so every downstream consumer
 *   (tenancy verifier, baseline-id registry, transcript adjudicator) reads the same structured `responseJson`.
 */
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import type { WireCredentialProvenance } from '../boundary/transport/broker.ts'
import { REDACTION_SENTINEL_RE } from '../boundary/custody/derived.ts'
import type { SignedUrlPersonaPrivilege } from '../kernel/index.ts'
import type { NamedSecret } from '../redact.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'

export interface HostExchangeCustodyMeta {
  readonly bodySha256?: string
  readonly actor: string
  readonly personaPrivilege: SignedUrlPersonaPrivilege
  readonly credentialFingerprint?: string | null
  readonly wireCredentialProvenance?: WireCredentialProvenance | null
  readonly egressIp?: string | null
  /** Strictly broker-observed request headers (`res.reqHeaders`), never overlaid with model `req.headers`. */
  readonly brokerReqHeaders: Readonly<Record<string, string>>
}

/** Persona-owned credential headers: the broker injects them, so they are never overlaid from caller headers on a persona hop. */
const PERSONA_OWNED_HEADERS: Readonly<Record<string, true>> = {
  authorization: true,
  'proxy-authorization': true,
  cookie: true,
}
/** True for a lower-cased persona-owned credential header name (the broker injects it on a persona hop). */
export const isPersonaOwnedHeader = (lowerName: string): boolean => Object.hasOwn(PERSONA_OWNED_HEADERS, lowerName)

/** Replace EXACT named-secret values (>= 6 chars) with their placeholders; no heuristic key/shape erasure. */
export function stripNamedSecrets(text: string, secrets: readonly NamedSecret[]): string {
  let out = text
  for (const s of secrets)
    if (s.value.length >= 6 && out.includes(s.value)) out = out.split(s.value).join(s.placeholder)
  return out
}

/**
 * Record-time response JSON: plain `JSON.parse` result when available, else the clean data row of a Next.js Server
 * Action `text/x-component` Flight body (`undefined` on error/auth-denial/redirect frames or non-Flight bodies).
 */
export function decodeRecordedResponseJson(
  parsed: unknown,
  headers: Readonly<Record<string, string>> | null | undefined,
  body: string | null | undefined,
  origin: string,
): unknown {
  return parsed !== undefined ? parsed : extractNextActionFlightData(headers, body, origin)
}

/** Recorded v9 exchange plus the consumed `cap:` handles read by the transcript adjudicator. */
type V9RecordedExchange = RecordedRequestExchange & {
  readonly consumedCapabilities?: readonly string[]
}

/** Canonical `cap:`-prefixed capability handle key ('' for a blank handle). */
function normalizeCapabilityHandleKey(handle: string): string {
  const t = handle.trim()
  if (!t) return ''
  return t.startsWith('cap:') ? t : `cap:${t}`
}

/** Capability-authenticated send (`capabilityId`, never persona-injected): the consumed `cap:` handle. */
function capabilityCustody(
  capabilityId: string | null | undefined,
): Pick<V9RecordedExchange, 'consumedCapabilities'> {
  const handle = typeof capabilityId === 'string' ? normalizeCapabilityHandleKey(capabilityId) : ''
  return handle ? { consumedCapabilities: [handle] } : {}
}

const lowerKeys = (headers: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))

/** Single authoritative v9 broker-exchange custody capture (strictly broker-observed reqHeaders, actor, credentialFingerprint, egressIp). */
export function captureV9ExchangeCustody(input: {
  readonly exchangeId: string
  readonly usePersona: boolean
  readonly principalId?: string | null
  readonly principalTier?: string | null
  /** Engine `capabilityId` (vault id or `cap:` handle) whose value the send carried; stamped as `consumedCapabilities`. */
  readonly capabilityId?: string | null
  /** Filtered headers actually passed to broker (`brokerReq.headers`, already stripped of persona-owned headers when `usePersona`). */
  readonly sentRequestHeaders?: Readonly<Record<string, string>>
  /** Pre-redaction `brokerReq.pathAndQuery` (D2a). When set, it is recorded on the trace plane with exact named secrets scrubbed. */
  readonly sentPathAndQuery?: string
  /** Exact named secrets to scrub from the trace-plane path and caller-header overlay (never heuristic redaction). */
  readonly secrets?: readonly NamedSecret[]
  readonly requestBody?: string
  readonly requestJson?: unknown
  readonly responseBody: string
  readonly responseJson?: unknown
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly timestampMs: number
  readonly brokerResult: {
    readonly origin: string
    readonly method: string
    readonly pathAndQuery: string
    readonly personaHandle: string | null
    readonly status: number
    readonly mediaType: string
    readonly reqHeaders: Readonly<Record<string, string>>
    readonly bodySha256: string
    readonly credentialFingerprint?: string
    readonly wireCredentialProvenance?: WireCredentialProvenance
    readonly egressIp?: string | null
  }
}): { readonly recorded: V9RecordedExchange; readonly meta: HostExchangeCustodyMeta } {
  const { brokerResult: res, usePersona, principalId, principalTier } = input
  const secrets = input.secrets ?? []
  // C1: Modern-SaaS custody keeps STRICTLY broker-observed res.reqHeaders (never overlays model req.headers).
  const brokerReqHeaders = lowerKeys(res.reqHeaders)
  // D2a trace plane: overlay the caller-sent headers (persona hops included; persona-owned credential headers are never
  // taken from the caller under a persona) so non-secret custom headers are not replayed as heuristic `[redacted]`
  // placeholders. A broker-observed placeholder the caller did NOT send (e.g. a broker-injected CSRF header) is dropped,
  // so a replay lets the broker inject it again instead of sending the literal placeholder (and suppressing injection).
  let traceReqHeaders: Record<string, string> = brokerReqHeaders
  if (input.sentRequestHeaders) {
    const sent = Object.fromEntries(
      Object.entries(lowerKeys(input.sentRequestHeaders))
        .filter(([k]) => !usePersona || !isPersonaOwnedHeader(k))
        .map(([k, v]) => [k, stripNamedSecrets(v, secrets)]),
    )
    const observed = Object.fromEntries(
      Object.entries(brokerReqHeaders).filter(
        ([k, v]) =>
          k in sent || isPersonaOwnedHeader(k) || !REDACTION_SENTINEL_RE.test(v),
      ),
    )
    traceReqHeaders = { ...observed, ...sent }
  }
  const tracePathAndQuery =
    typeof input.sentPathAndQuery === 'string' && input.sentPathAndQuery.startsWith('/')
      ? stripNamedSecrets(input.sentPathAndQuery, secrets)
      : res.pathAndQuery
  const actor = (res.personaHandle ?? (usePersona ? principalId : null) ?? 'anon').trim() || 'anon'
  const personaPrivilege: SignedUrlPersonaPrivilege = !usePersona
    ? 'anon'
    : principalTier === 'high'
      ? 'privileged'
      : 'unprivileged'
  const meta: HostExchangeCustodyMeta = {
    bodySha256: res.bodySha256,
    actor,
    personaPrivilege,
    credentialFingerprint: res.credentialFingerprint ?? null,
    wireCredentialProvenance: res.wireCredentialProvenance ?? null,
    egressIp: res.egressIp ?? null,
    brokerReqHeaders,
  }
  const recorded: V9RecordedExchange = {
    exchangeId: input.exchangeId,
    origin: res.origin,
    method: res.method,
    pathAndQuery: tracePathAndQuery,
    ...(usePersona && actor !== 'anon' ? { persona: actor } : {}),
    requestHeaders: traceReqHeaders,
    ...(input.requestBody !== undefined ? { requestBody: input.requestBody } : {}),
    ...(input.requestJson !== undefined ? { requestJson: input.requestJson } : {}),
    status: res.status,
    mediaType: res.mediaType,
    responseHeaders: { ...input.responseHeaders },
    responseBody: input.responseBody,
    ...(input.responseJson !== undefined ? { responseJson: input.responseJson } : {}),
    timestampMs: input.timestampMs,
    ...capabilityCustody(input.capabilityId),
  }
  return { recorded, meta }
}
