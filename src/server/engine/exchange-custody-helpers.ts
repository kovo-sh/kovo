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
import { toCanonicalOrigin } from '../core/ports/floor-and-load.ts'
import { extractNextActionFlightData } from '../core/http/next-flight.ts'
import {
  type RawCallerHeaders,
  type SentRequestHeaders,
  sentHeaderFields,
} from '../core/http/header-planes.ts'
import { RFC_REQUEST_CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import { buildPersonaHeader, type ResolvedPersona } from '../boundary/custody/vault.ts'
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

/**
 * True for a lower-cased header name the broker owns on a persona hop, never overlaid from caller headers: the RFC
 * credential carriers, and every header the persona's own vault sends (`vaultHeaderNames`, e.g. a proven session token).
 */
export const isPersonaOwnedHeader = (
  lowerName: string,
  vaultHeaderNames: readonly string[],
): boolean =>
  RFC_REQUEST_CREDENTIAL_HEADERS.includes(lowerName) || vaultHeaderNames.includes(lowerName)

/**
 * The lower-cased credential header names `persona`'s vault sends to `origin`, known before the broker attests them
 * (`WireCredentialProvenance.vaultHeaderNames`). Operator-declared routing headers are public request state, not custody.
 */
export function personaVaultHeaderNames(
  persona: ResolvedPersona | undefined,
  origin: string,
): readonly string[] {
  const target = toCanonicalOrigin(origin)
  if (!persona || target === null) return []
  const routing = new Set(Object.keys(persona.routingHeaders ?? {}).map(k => k.toLowerCase()))
  return Object.keys(buildPersonaHeader(persona, target) ?? {})
    .map(k => k.toLowerCase())
    .filter(k => !routing.has(k))
}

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

const lowerKeys = (headers: Readonly<Record<string, string>>): Record<string, string> =>
  Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]))

/** Single authoritative v9 broker-exchange custody capture (strictly broker-observed reqHeaders, actor, credentialFingerprint, egressIp). */
export function captureV9ExchangeCustody(input: {
  readonly exchangeId: string
  readonly usePersona: boolean
  readonly principalId?: string | null
  readonly principalTier?: string | null
  /** Filtered headers actually passed to broker (`brokerReq.headers`, already stripped of persona-owned headers when `usePersona`). */
  readonly callerRequestHeaders?: RawCallerHeaders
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
    readonly reqHeaders: SentRequestHeaders
    readonly bodySha256: string
    readonly credentialFingerprint?: string
    readonly wireCredentialProvenance?: WireCredentialProvenance
    readonly egressIp?: string | null
  }
}): { readonly recorded: RecordedRequestExchange; readonly meta: HostExchangeCustodyMeta } {
  const { brokerResult: res, usePersona, principalId, principalTier } = input
  const secrets = input.secrets ?? []
  // C1: Modern-SaaS custody keeps STRICTLY broker-observed res.reqHeaders (never overlays model req.headers).
  const brokerReqHeaders = lowerKeys(sentHeaderFields(res.reqHeaders))
  // D2a trace plane: overlay the caller-sent headers (persona hops included; persona-owned credential headers are never
  // taken from the caller under a persona) so non-secret custom headers are not replayed as heuristic `[redacted]`
  // placeholders. A broker-observed placeholder the caller did NOT send (e.g. a broker-injected CSRF header) is dropped,
  // so a replay lets the broker inject it again instead of sending the literal placeholder (and suppressing injection).
  const vaultHeaderNames = res.wireCredentialProvenance?.vaultHeaderNames ?? []
  let traceReqHeaders: Record<string, string> = brokerReqHeaders
  if (input.callerRequestHeaders) {
    const sent = Object.fromEntries(
      Object.entries(lowerKeys(input.callerRequestHeaders))
        .filter(([k]) => !usePersona || !isPersonaOwnedHeader(k, vaultHeaderNames))
        .map(([k, v]) => [k, stripNamedSecrets(v, secrets)]),
    )
    const observed = Object.fromEntries(
      Object.entries(brokerReqHeaders).filter(
        ([k, v]) =>
          k in sent || isPersonaOwnedHeader(k, vaultHeaderNames) || !REDACTION_SENTINEL_RE.test(v),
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
  const recorded: RecordedRequestExchange = {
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
  }
  return { recorded, meta }
}
