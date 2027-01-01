/**
 * Structured auth-denial wire codes, each partitioned by kind: a code naming a dead / absent session is
 * `unauthenticated` (401), a code naming an authenticated refusal is `forbidden` (403). Exact keys, never prose; the one
 * table the Flight row classifier and the REST / WS codecs share (re-exported by `next-flight.ts`).
 */

/** Structural auth-denial partition: an unauthenticated (dead / absent session, 401) vs. an authenticated refusal (403). */
export type AuthDenialKind = 'unauthenticated' | 'forbidden'

// @syntactic-regex: wire-grammar (exact `code` / `error` wire tokens emitted by tRPC, gRPC-status, GraphQL and REST APIs)
export const AUTH_DENIAL_CODE_KINDS: Readonly<Record<string, AuthDenialKind>> = Object.freeze({
  UNAUTHENTICATED: 'unauthenticated',
  UNAUTHORIZED: 'unauthenticated',
  UNAUTHORISED: 'unauthenticated',
  NOT_AUTHENTICATED: 'unauthenticated',
  AUTH_REQUIRED: 'unauthenticated',
  AUTHENTICATION_REQUIRED: 'unauthenticated',
  LOGIN_REQUIRED: 'unauthenticated',
  SESSION_EXPIRED: 'unauthenticated',
  INVALID_SESSION: 'unauthenticated',
  FORBIDDEN: 'forbidden',
  ACCESS_DENIED: 'forbidden',
  PERMISSION_DENIED: 'forbidden',
  NOT_AUTHORIZED: 'forbidden',
  INSUFFICIENT_PERMISSIONS: 'forbidden',
})

/**
 * Canonical wire-code spelling of a whole token or short message: camelCase split, upper-cased, whitespace / `.` / `-`
 * runs read as `_`, trailing sentence punctuation dropped (`"Not authorized."` -> `NOT_AUTHORIZED`, `notFound` ->
 * `NOT_FOUND`). The whole string is the code: prose around a code word never normalizes onto a table key.
 */
export function wireCodeOf(raw: string): string {
  return stripTrailingSentencePunctuation(raw.trim())
    .replace(/([a-z\d])([A-Z])/g, '$1_$2')
    .toUpperCase()
    .replace(/[\s.-]+/g, '_')
}

/**
 * Drops a trailing `.` / `!` run with one linear backward scan. Wire strings reach {@link wireCodeOf} whole (up to the
 * codec body ceilings), so an end-anchored `/[.!]+$/` would backtrack O(n^2) over a long interior punctuation run.
 */
function stripTrailingSentencePunctuation(text: string): string {
  let end = text.length
  while (end > 0 && (text[end - 1] === '.' || text[end - 1] === '!')) end -= 1
  return text.slice(0, end)
}

/** Kind of a string that is, as a whole, an {@link AUTH_DENIAL_CODE_KINDS} key ({@link wireCodeOf}); else `null`. */
export function authDenialCodeKindOf(raw: unknown): AuthDenialKind | null {
  if (typeof raw !== 'string') return null
  const code = wireCodeOf(raw)
  return Object.hasOwn(AUTH_DENIAL_CODE_KINDS, code) ? AUTH_DENIAL_CODE_KINDS[code]! : null
}
