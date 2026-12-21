/**
 * GraphQL confirmed-endpoint matching and the read-only operation classifier (over the ONE spec parser in
 * `core/graphql/lexer.ts`), plus APQ extension helpers. Split out of `policy.ts`, which re-exports the public surface.
 */
import { createHash } from 'node:crypto'
import { ABSOLUTE_URL_RE, canonicalPathAndQuery, normalizeScopeOrigin } from './policy-origins.ts'
import { parseGraphqlExecutableDocument } from '../graphql/lexer.ts'

// kovo-cap: physical:GRAPHQL_BODY_PARSE_DOS_GUARD — caller-controlled GraphQL body length tokenized per request.
export const MAX_GRAPHQL_READONLY_BODY_CHARS = 64 * 1024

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

/**
 * Read-only GraphQL document: it parses under the single spec parser, `operationName` (exactly as sent; `null` when
 * absent) selects a `query`, and NO operation in the document is a mutation/subscription. Malformed, over-budget, SDL,
 * or ambiguous documents (multi-op without `operationName`, unknown name) fail closed. Aliases are ordinary fields.
 */
export function isStrictReadOnlyGraphqlDocument(
  source: string,
  operationName: string | null,
): boolean {
  const parsed = parseGraphqlExecutableDocument(source, operationName)
  return (
    parsed.ok &&
    parsed.selected.kind === 'query' &&
    parsed.operations.every(op => op.type === 'query')
  )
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
