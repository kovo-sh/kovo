/**
 * The value grammars of the two credential carriers, each its own branded type: a cookie holds any RFC 6265
 * `cookie-octet` (signed, percent-encoded and sealed sessions), a bearer an RFC 6750 `token68` or the `id|secret` form
 * some servers mint. Neither is decided by the grammar alone: `isTokenLike` adds the shared randomness floor, and a
 * discovered bearer still has to pass the replay sandwich (`persona-token-discovery.ts`).
 */
declare const cookieValueBrand: unique symbol
declare const bearerValueBrand: unique symbol

export type CookieCredentialValue = string & { readonly [cookieValueBrand]: true }
export type BearerCredentialValue = string & { readonly [bearerValueBrand]: true }

// @syntactic-regex: rfc RFC 6265 §4.1.1 cookie-value: cookie-octets, optionally inside DQUOTEs; 16 octets or more
const COOKIE_CREDENTIAL_RE = /^(?:[!#-+\--:<-[\]-~]{16,}|"[!#-+\--:<-[\]-~]{16,}")$/
// @syntactic-regex: rfc RFC 6750 §2.1 b64token characters plus the `|` of an `id|secret` token; 16 or more, never `:`
const BEARER_CREDENTIAL_RE = /^[A-Za-z0-9._~+/=|-]{16,}$/

/** No upper bound on either: a large credential is held (and scrubbed) whole. */
export const cookieCredentialValue = (value: string): CookieCredentialValue | null =>
  COOKIE_CREDENTIAL_RE.test(value) ? (value as CookieCredentialValue) : null

export const bearerCredentialValue = (value: string): BearerCredentialValue | null =>
  BEARER_CREDENTIAL_RE.test(value) ? (value as BearerCredentialValue) : null

/** The text a cookie value encodes: percent-encoding is no randomness of its own (`theme%3Ddark` holds no digit). */
export function percentDecoded(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value // a bare `%`: the value is what it says
  }
}

/** Shannon entropy (bits/char) plus mixed letter/digit classes: random tokens, not words, paths, or numbers. */
export function isTokenLike(credential: CookieCredentialValue | BearerCredentialValue): boolean {
  const value = percentDecoded(credential)
  if (value.startsWith('/') || value.includes('//')) return false
  if (!/[A-Za-z]/.test(value) || !/[0-9]/.test(value)) return false
  const counts = new Map<string, number>()
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let bits = 0
  for (const count of counts.values()) {
    const p = count / value.length
    bits -= p * Math.log2(p)
  }
  return bits >= 3
}
