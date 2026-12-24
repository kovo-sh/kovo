/**
 * GraphQL confirmed-endpoint matching, APQ extension helpers and the shared read-verb egress verdict. Split out of
 * `policy.ts`, which re-exports the public surface; read-ness itself is the protocol codec's
 * (`protocol/request-state-effect.ts`, `protocol/graphql-document-ops.ts`).
 */
import { createHash } from 'node:crypto'
import { classifyRequestStateEffect } from '../../protocol/request-state-effect.ts'
import { detectMethodOverride, isReadOnlyHttpMethod } from './policy-method-override.ts'
import type { MethodOverrideDetection } from './policy-method-override.ts'
import { ABSOLUTE_URL_RE, canonicalPathAndQuery, normalizeScopeOrigin } from './policy-origins.ts'

// kovo-cap: physical:GRAPHQL_BODY_PARSE_DOS_GUARD — caller-controlled GraphQL body length tokenized per request.
export const MAX_GRAPHQL_READONLY_BODY_CHARS = 64 * 1024

/** The whole wire request an egress gate judges (raw method: override carriers are resolved here, not by callers). */
interface EgressRequest {
  readonly method: string
  readonly pathAndQuery: string
  readonly headers?: Record<string, string | string[] | undefined> | null | undefined
  readonly body?: string | null | undefined
}

/** Single-valued header record for the protocol codec (repeated values joined per RFC 9110 §5.3). */
export function wireHeaders(headers: EgressRequest['headers']): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers ?? {}).flatMap(([k, v]) =>
      v === undefined ? [] : [[k, Array.isArray(v) ? v.join(', ') : v]],
    ),
  )
}

/**
 * systemic-91b244a383: the ONE "safe HTTP read" verdict of every egress gate. A read verb is admitted as a read only
 * when no method-override carrier (or unscannable body) rides it AND the whole request's three-valued state effect is
 * `read`: a URL GraphQL mutation, a `?extensions=` persisted document or a repeated `?query=` key is `unknown` and may
 * mutate. A GraphQL `POST` read is never admitted here; it also needs a confirmed endpoint
 * (`isVerifiedReadOnlyGraphqlQuery`). Pass `override` when the caller already scanned this same request.
 */
export function isReadOnlyEgressRequest(
  request: EgressRequest,
  override: MethodOverrideDetection = detectMethodOverride({
    method: request.method,
    pathAndQuery: request.pathAndQuery,
    ...(request.headers ? { headers: request.headers } : {}),
    body: request.body ?? null,
  }),
): boolean {
  if (override.hasOverrideRisk || !isReadOnlyHttpMethod(override.effectiveMethod, request.body))
    return false
  const effect = classifyRequestStateEffect({
    method: override.effectiveMethod,
    pathAndQuery: request.pathAndQuery,
    headers: wireHeaders(request.headers),
    body: { kind: 'text', text: request.body ?? '' },
  })
  return effect === 'read'
}

/** GraphQL-over-HTTP request envelope members (`query` / `operationName` / `variables` / `extensions`). */
export function isGraphqlEnvelopeKey(key: string): boolean {
  switch (key) {
    case 'query':
    case 'operationName':
    case 'variables':
    case 'extensions':
      return true
    default:
      return false
  }
}

/** Endpoint comparison key: canonical pathname, query dropped, lower-cased, trailing slashes trimmed. */
const graphqlPathnameKey = (canonical: string): string =>
  canonical.split('?', 1)[0]!.toLowerCase().replace(/\/+$/, '') || '/'

/**
 * Exact match against host-confirmed GraphQL endpoints (`H-3`).
 * Entries may be canonical pathnames (`/graphql`, `/api/v2/gql`) or full URLs
 * (`https://app.example/graphql`, which additionally bind the origin).
 */
export function matchesConfirmedGraphqlEndpoint(
  pathAndQuery: string,
  confirmedEndpoints: readonly string[],
  origin?: string,
): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return false
  const reqPathname = graphqlPathnameKey(canonical)
  const reqOrigin = origin ? normalizeScopeOrigin(origin) : null

  for (const rawEntry of confirmedEndpoints) {
    const entry = (rawEntry ?? '').trim()
    if (!entry) continue
    if (ABSOLUTE_URL_RE.test(entry)) {
      try {
        const parsed = new URL(entry)
        const entryOrigin = normalizeScopeOrigin(parsed.origin)
        const entryCanon = canonicalPathAndQuery(`${parsed.pathname}${parsed.search}`)
        if (!entryOrigin || entryCanon === null) continue
        if (reqOrigin && entryOrigin !== reqOrigin) continue
        if (graphqlPathnameKey(entryCanon) === reqPathname) return true
      } catch {
        continue
      }
    } else {
      const entryCanon = canonicalPathAndQuery(entry)
      if (entryCanon === null) continue
      if (graphqlPathnameKey(entryCanon) === reqPathname) return true
    }
  }
  return false
}

export interface VerifiedGraphqlOptions {
  /**
   * Host-confirmed GraphQL endpoints (`H-3`): ONLY these exact endpoints qualify. Omitted (or `[]`) = no confirmed
   * endpoint, so no request is a verified GraphQL read — a URL path is never evidence of a GraphQL mount.
   */
  confirmedEndpoints?: readonly string[]
  /** Request origin (used when `confirmedEndpoints` includes full URLs). */
  origin?: string
  /** Request HTTP method (defaults to `POST`). */
  method?: string
}

// C14: Apollo APQ (automatic persisted queries) Tier-1 negotiation + read-only privileged exploration guard.
const APQ_HASH_RE = /^[0-9a-f]{64}$/i
export function apqPersistedQuery(ext: unknown): Record<string, unknown> | null {
  if (!ext || typeof ext !== 'object' || Array.isArray(ext)) return null
  const keys = Object.keys(ext),
    pq = (ext as Record<string, unknown>).persistedQuery
  if (
    keys.length !== 1 ||
    keys[0] !== 'persistedQuery' ||
    !pq ||
    typeof pq !== 'object' ||
    Array.isArray(pq)
  )
    return null
  const rec = pq as Record<string, unknown>
  const ok = Object.keys(rec).every(k => k === 'version' || k === 'sha256Hash') && rec.version === 1
  return ok && typeof rec.sha256Hash === 'string' && APQ_HASH_RE.test(rec.sha256Hash) ? rec : null
}
export function isDocumentBoundApqExtension(ext: unknown, document: string): boolean {
  const pq = apqPersistedQuery(ext)
  return (
    pq !== null &&
    String(pq.sha256Hash).toLowerCase() === createHash('sha256').update(document).digest('hex')
  )
}

export type ApqTier1Negotiation =
  | { readonly kind: 'not_apq' }
  | { readonly kind: 'negotiate' | 'pass'; readonly sha256Hash: string }
