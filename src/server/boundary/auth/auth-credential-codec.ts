/**
 * THE persona credential codec (leaf module: imports only `core/**`, `public-suffix` and custody value helpers, never a
 * persona-auth strategy, so browser-session and persona-auth modules share it without an import cycle):
 *
 * - bearer: `bearerOf` is the RFC 6750 §2.1 `token68` grammar of `core/http/auth-credentials.ts`;
 * - JWT: one base64url claims decoder (`decodeJwtClaims`), its typed projection (`decodeJwtPayload`), the structural
 *   `isJwtShaped` check and the one `exp` reader (`earliestJwtExpMs`);
 * - cookies: `cookieCodec` is the one RFC 6265 `Set-Cookie` / `Cookie` codec behind the persona jar, the session pool
 *   and the broker jar. `parseSetCookieRecord` records deletions (`name=`, `Max-Age<=0`, past `Expires`) as tombstones
 *   instead of dropping them, so a server-side logout/rotation masks the stale bundle cookie; `merge` applies
 *   tombstones as removals and never emits them; `jarKey` is the one canonical (name, host-only | domain scope, path,
 *   partition) identity;
 * - `promoteFlatSessionBundle` lifts a flat `Cookie` / `Bearer` / custom-header session into an equivalent composite
 *   bundle so a Set-Cookie overlay never drops the base credential.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  admitCustodyCookie,
  cookieSlotKey,
  custodyHeaderMap,
  defaultCookiePath,
  isTrustworthyCookieOrigin,
  type CookieSlotKey,
  type CustodyHeaderMap,
  type MintedPersonaSession,
  type PersonaCookieRecord,
  type PersonaCredentialBundle,
} from '../custody/vault-bundle.ts'
import { wasSentAsNone } from '../custody/lab-cookie-origin.ts'
import { custodySetCookieLines } from '../custody/set-cookie-lines.ts'
import { isPublicSuffixHost } from '../../public-suffix.ts'
import { bearerToken68, parseAuthCredentials } from '../../core/http/auth-credentials.ts'
import {
  canonicalCookieDomain,
  cookieDomainMatchesHost,
  recordedCookieDomain,
} from '../../core/http/cookie-scope.ts'
import {
  setCookieAttributes,
  setCookieDomain,
  setCookieExpiresAt,
  setCookiePrefixAdmits,
} from '../../core/http/html-wire-codec.ts'
import { decodeJwtClaims } from '../../core/http/jwt-claims.ts'
import { redact } from '../../redact.ts'
import { LAST_COOKIE_DATE_MS } from '../custody/persona-session-snapshot.ts'

// ---------------------------------------------------------------------------------------------------------------
// Bearer + JWT
// ---------------------------------------------------------------------------------------------------------------

// @syntactic-regex: rfc RFC 6750 §2.1 Bearer credentials whose token is the `id|secret` form (`|` is outside token68)
const PIPED_BEARER_RE = /^[\t ]*Bearer +([A-Za-z0-9._~+/-]+(?:\|[A-Za-z0-9._~+/-]+)+=*)[\t ]*$/i

/**
 * The `Bearer` token of an `Authorization` value: RFC 6750 `token68` (canonical `bearerToken68`) or the `id|secret` form
 * some servers mint; `null` for anything else.
 */
export const bearerOf = (authorization: string | null | undefined): string | null =>
  typeof authorization === 'string'
    ? (bearerToken68(authorization) ?? PIPED_BEARER_RE.exec(authorization)?.[1] ?? null)
    : null

export { decodeJwtClaims }

/** Typed registered claims (`exp` / `iat` numeric, `sub` / `sid` string) of a JWT; absent or ill-typed claims dropped. */
export function decodeJwtPayload(
  jwt: string,
): { exp?: number; iat?: number; sub?: string; sid?: string } | null {
  const claims = decodeJwtClaims(jwt)
  if (!claims) return null
  return {
    ...(typeof claims.exp === 'number' ? { exp: claims.exp } : {}),
    ...(typeof claims.iat === 'number' ? { iat: claims.iat } : {}),
    ...(typeof claims.sub === 'string' ? { sub: claims.sub } : {}),
    ...(typeof claims.sid === 'string' ? { sid: claims.sid } : {}),
  }
}

/** `s` without its trailing `=` padding (canonical base64 may legally omit it; base64url never carries it). */
function unpadded(s: string): string {
  let end = s.length
  while (end > 0 && s[end - 1] === '=') end--
  return s.slice(0, end)
}

/** Strict canonical base64 / base64url decode to UTF-8 text (`null`: not canonical, or not valid UTF-8). */
export function decodeCanonicalText(
  segment: string,
  encoding: 'base64' | 'base64url',
): string | null {
  if (segment.length === 0) return null
  const bytes = Buffer.from(segment, encoding)
  if (unpadded(bytes.toString(encoding)) !== unpadded(segment)) return null
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  } catch {
    return null
  }
}

/**
 * RFC 7617 `Basic` user-id of a canonical base64 `token68` (the decoded `user-id:password` text before its first `:`).
 * The password half is dropped here and never leaves this function. `null` when not canonical base64 / UTF-8, or no
 * non-empty user-id precedes a `:`.
 */
export function basicUserIdOf(token68: string): string | null {
  const decoded = decodeCanonicalText(token68, 'base64')
  const colon = decoded?.indexOf(':') ?? -1
  return colon > 0 ? decoded!.slice(0, colon) : null
}

/** The RFC 7617 `Basic` user-id of an `Authorization` credentials value (RFC 9110 §11.4 grammar), else `null`. */
export function basicAuthorizationUserId(authorization: string): string | null {
  const credentials = parseAuthCredentials(authorization)
  return credentials?.scheme === 'basic' && 'token68' in credentials
    ? basicUserIdOf(credentials.token68)
    : null
}

export function isJwtTokenCharCode(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 45 || // -
    code === 95 || // _
    code === 46 // .
  )
}

/** One JWT-shape predicate (storage scan, wire bearer, login-body discovery): JSON header + decodable object payload. */
export function isJwtShaped(value: string): boolean {
  if (value.length <= 40 || !value.startsWith('eyJ')) return false
  const parts = value.split('.')
  if (parts.length !== 3 || parts[0]!.length < 8 || parts[1]!.length < 8) return false
  for (let index = 0; index < value.length; index += 1) {
    if (!isJwtTokenCharCode(value.charCodeAt(index))) return false
  }
  return decodeJwtClaims(value) !== null
}

/**
 * Earliest finite `exp` (epoch ms, floored) among the JWT-shaped values (a `Bearer` value is read through
 * {@link bearerOf}); expired claims are included. `null` when no value is a JWT carrying a numeric `exp`.
 */
export function earliestJwtExpMs(values: Iterable<string>): number | null {
  let earliest: number | null = null
  for (const raw of values) {
    const value = bearerOf(raw) ?? raw.trim()
    if (!isJwtShaped(value)) continue
    const exp = decodeJwtClaims(value)?.exp
    if (typeof exp !== 'number' || !Number.isFinite(exp)) continue
    const ms = Math.floor(exp * 1000)
    if (earliest === null || ms < earliest) earliest = ms
  }
  return earliest
}

/** Dot-path string read from a JSON login/refresh body (trimmed, non-empty), else `null`. */
export function getJsonPath(obj: unknown, path: string): string | null {
  const parts = path
    .split('.')
    .map(s => s.trim())
    .filter(Boolean)
  let cur: unknown = obj
  for (const part of parts) {
    if (!cur || typeof cur !== 'object' || !(part in (cur as Record<string, unknown>))) {
      return null
    }
    cur = (cur as Record<string, unknown>)[part]
  }
  return typeof cur === 'string' && cur.trim() ? cur.trim() : null
}

/** Secret-safe upstream error text: every submitted secret (>= 4 chars) redacted. */
export function sanitizeErrorText(text: string, secrets: readonly string[]): string {
  const named = secrets
    .filter(s => s.length >= 4)
    .map(value => ({ value, placeholder: '[redacted]' }))
  return redact(text, named).slice(0, 320)
}

// ---------------------------------------------------------------------------------------------------------------
// Cookies
// ---------------------------------------------------------------------------------------------------------------

/** One RFC 6265 §5.2-parsed `Set-Cookie` line (the single codec behind the persona and broker jars). */
export interface ParsedSetCookie {
  name: string
  value: string
  /** Request-host-only scope (no `Domain`, or a `Domain` equal to a public-suffix request host). */
  hostOnly: boolean
  /** Lower-cased scope hostname: the request host when host-only, else the `Domain` attribute. */
  domain: string
  /** Absolute `Path` attribute; `undefined` when omitted or non-absolute (caller applies the default-path rule). */
  path: string | undefined
  secure: boolean
  httpOnly: boolean
  sameSite: 'Strict' | 'Lax' | 'None' | undefined
  /** CHIPS `Partitioned` attribute (judged by presence, like `Secure`): the cookie is keyed to its top-level site. */
  partitioned: boolean
  /** Epoch-ms expiry (Max-Age wins over Expires in either order); `undefined` = session cookie. */
  expiresAt: number | undefined
  /** True when Max-Age <= 0 or the effective expiry is already past (a server-side deletion). */
  expired: boolean
}

type JarSlot = Pick<
  PersonaCookieRecord,
  'name' | 'domain' | 'path' | 'partitioned' | 'partitionKey'
>

export interface CookieCodec {
  /**
   * Parse one `Set-Cookie` line received from `url` through the shared RFC 6265 codec (`html-wire-codec.ts`). `null`
   * for a malformed name/value, a `__Host-` / `__Secure-` prefix violation, or a `Domain` the user agent must ignore
   * (RFC 6265 §5.3 steps 5-6): an invalid or foreign domain, or a public suffix other than the request host itself.
   */
  parseSetCookie(line: string, url: URL, now?: number): ParsedSetCookie | null
  /** One `Set-Cookie` line as a jar record; a deletion is a tombstone (`value: ''`, `expires: 0`), never `null`. */
  parseSetCookieRecord(line: string, url: URL): PersonaCookieRecord | null
  /**
   * Every `Set-Cookie` record a response at `url` may legitimately set: tombstones kept, `Secure` cookies from an
   * untrustworthy origin (plain HTTP off loopback) and foreign/public-suffix `Domain=` attributes rejected.
   */
  readSetCookie(headers: Headers, url: URL): PersonaCookieRecord[]
  /** A raw `Cookie:` header as host-scoped HttpOnly records for `origin` (first occurrence of a name wins). */
  parseCookieHeader(value: string | null | undefined, origin: string): PersonaCookieRecord[]
  /** RFC 6265 §5.4 `Cookie` header serialization (`name=value; ...`) of pairs or jar records. */
  serializeCookieHeader(
    cookies: Iterable<readonly [string, string]> | readonly PersonaCookieRecord[],
  ): string
  /**
   * The {@link CookieSlotKey} a `Set-Cookie` line can tell: whether the cookie is `Partitioned`, never under which site.
   */
  jarKey(cookie: JarSlot): CookieSlotKey
  /**
   * Overlay `cookies` onto `bundle.cookies` (later wins per slot); tombstones remove the match. Cookies keyed to two
   * known sites are two slots; one whose site is not known replaces every partition of its {@link CookieCodec.jarKey}. A
   * held `Cookie`-header pair never had its scope observed, so a cookie of either scope on its host replaces it.
   */
  merge(
    bundle: PersonaCredentialBundle | undefined,
    cookies: readonly PersonaCookieRecord[],
  ): PersonaCredentialBundle | undefined
  /** True when a jar record represents a deleted/expired cookie (`value === ''` or `expires` in the past). */
  isTombstone(cookie: PersonaCookieRecord, nowMs?: number): boolean
  /** RFC 6265 §5.2.4: an absolute `Path` attribute, else the request path's default-path directory. */
  defaultPath(rawPath: string | undefined, requestPathname: string): string
}

function isTombstone(cookie: PersonaCookieRecord, nowMs = Date.now()): boolean {
  if (cookie.value === '') return true
  return (
    typeof cookie.expires === 'number' && Number.isFinite(cookie.expires) && cookie.expires <= nowMs
  )
}

function jarKey({ name, domain, path, partitioned, partitionKey }: JarSlot): CookieSlotKey {
  const isPartitioned = partitioned === true || partitionKey !== undefined
  return cookieSlotKey({ name, domain, path, partitioned: isPartitioned })
}

/** Whether two cookies can be the same one: the same slot, or a partition whose site either side does not know. */
const isSameSlot = (a: JarSlot, b: JarSlot): boolean =>
  jarKey(a) === jarKey(b) &&
  (a.partitionKey === undefined ||
    b.partitionKey === undefined ||
    a.partitionKey === b.partitionKey)

/**
 * Whether a held cookie is known only as a `Cookie` request pair (`parseCookieHeader`): one seen being issued, or read
 * from a browser jar, records a `SameSite`.
 */
const isRequestPair = (cookie: PersonaCookieRecord): boolean =>
  cookie.sameSite === undefined && cookie.issuedSameSite === undefined

/** {@link jarKey} without the scope kind and partition a request pair cannot tell. */
const requestPairKey = (cookie: JarSlot): string =>
  `${cookie.name}\0${canonicalCookieDomain(cookie.domain)}\0${cookie.path}`

function merge(
  bundle: PersonaCredentialBundle | undefined,
  cookies: readonly PersonaCookieRecord[],
): PersonaCredentialBundle | undefined {
  const merged = new Map<CookieSlotKey, PersonaCookieRecord>()
  for (const cookie of bundle?.cookies ?? []) merged.set(cookieSlotKey(cookie), cookie)
  const now = Date.now()
  const requestPairs = new Map<string, CookieSlotKey>()
  for (const [key, cookie] of merged)
    if (isRequestPair(cookie)) requestPairs.set(requestPairKey(cookie), key)
  for (const cookie of cookies) {
    const pairKey = requestPairKey(cookie)
    const held = requestPairs.get(pairKey)
    if (held !== undefined) merged.delete(held)
    requestPairs.delete(pairKey)
    const slot = cookieSlotKey(cookie)
    const isCleared = isTombstone(cookie, now)
    for (const [key, prior] of merged)
      if ((isCleared || key !== slot) && isSameSlot(prior, cookie)) merged.delete(key)
    if (!isCleared) merged.set(slot, cookie)
  }
  const all = [...merged.values()]
  if (!bundle && !all.length) return undefined
  const { cookies: _prior, ...rest } = bundle ?? {}
  return { ...rest, v: 2, ...(all.length ? { cookies: all } : {}) }
}

function defaultPath(rawPath: string | undefined, requestPathname: string): string {
  return rawPath?.startsWith('/') ? rawPath : defaultCookiePath(requestPathname)
}

function parseSetCookie(line: string, requestUrl: URL, now = Date.now()): ParsedSetCookie | null {
  const cookie = setCookieAttributes(line)
  if (!cookie || /[\r\n\0;]/.test(cookie.name) || /[\r\n\0]/.test(cookie.value)) return null
  const scope = setCookieDomain(cookie)
  if (scope.kind === 'invalid' || !setCookiePrefixAdmits(cookie)) return null
  const { name, value, attributes } = cookie
  const domainAttr = scope.kind === 'domain' ? scope.domain : undefined
  const rawPath = attributes.get('path')
  const path = rawPath?.startsWith('/') ? rawPath : undefined
  const sameSiteAttr = attributes.get('samesite')?.toLowerCase()
  const sameSite: ParsedSetCookie['sameSite'] =
    sameSiteAttr === 'strict'
      ? 'Strict'
      : sameSiteAttr === 'lax'
        ? 'Lax'
        : sameSiteAttr === 'none'
          ? 'None'
          : undefined
  const [secure, httpOnly] = [attributes.has('secure'), attributes.has('httponly')]
  const host = requestUrl.hostname.toLowerCase()
  let hostOnly = domainAttr === undefined
  // `localhost` is not a registry suffix: `Domain=localhost` keeps sharing across `*.localhost` authorized labs.
  if (domainAttr !== undefined && domainAttr !== 'localhost' && isPublicSuffixHost(domainAttr)) {
    if (domainAttr !== host) return null
    hostOnly = true
  }
  if (domainAttr !== undefined && !cookieDomainMatchesHost(domainAttr, host)) return null
  // RFC 6265 §5.3: an expiry past the last representable date is that date (`Max-Age` has no upper bound).
  const issuedExpiry = setCookieExpiresAt(cookie, now)
  const expiresAt =
    issuedExpiry === undefined ? undefined : Math.min(issuedExpiry, LAST_COOKIE_DATE_MS)
  return {
    name,
    value,
    hostOnly,
    domain: hostOnly ? host : domainAttr!,
    path,
    secure,
    httpOnly,
    sameSite,
    partitioned: attributes.has('partitioned'),
    expiresAt,
    expired: expiresAt !== undefined && expiresAt <= now,
  }
}

function parseSetCookieRecord(line: string, url: URL): PersonaCookieRecord | null {
  const parsed = parseSetCookie(line, url)
  if (!parsed) return null
  const issued = wasSentAsNone(line) ? 'None' : (parsed.sameSite ?? 'omitted')
  const base = {
    name: parsed.name,
    domain: recordedCookieDomain(parsed.domain, parsed.hostOnly),
    path: defaultPath(parsed.path, url.pathname),
    ...(parsed.partitioned ? { partitioned: true } : {}),
  }
  if (!parsed.value || parsed.expired) return { ...base, value: '', expires: 0 }
  return {
    ...base,
    value: parsed.value,
    ...(parsed.httpOnly ? { httpOnly: true } : {}),
    ...(parsed.secure ? { secure: true } : {}),
    ...(parsed.sameSite ? { sameSite: parsed.sameSite } : {}),
    // EXP-B3A: custody observed this raw `Set-Cookie`, so an absent attribute is attested `'omitted'`; browsers reject a
    // `SameSite=None` cookie without `Secure` outright, so that one stays unattested. A lab cookie Kovo handed on as
    // `Lax` is held as that, and attested as the `None` the app sent.
    ...(parsed.sameSite === 'None' && !parsed.secure ? {} : { issuedSameSite: issued }),
    ...(parsed.expiresAt !== undefined ? { expires: parsed.expiresAt } : {}),
  }
}

function readSetCookie(headers: Headers, url: URL): PersonaCookieRecord[] {
  const host = url.hostname.toLowerCase()
  const records: PersonaCookieRecord[] = []
  for (const line of custodySetCookieLines(headers.getSetCookie())) {
    const cookie = parseSetCookieRecord(line, url)
    if (!cookie || (cookie.secure && !isTrustworthyCookieOrigin(url))) continue
    const domain = canonicalCookieDomain(cookie.domain)
    if (domain !== host && (!cookieDomainMatchesHost(domain, host) || isPublicSuffixHost(domain)))
      continue
    records.push(cookie)
  }
  return records
}

function parseCookieHeader(
  value: string | null | undefined,
  origin: string,
): PersonaCookieRecord[] {
  if (!value || typeof value !== 'string') return []
  let host = ''
  let secure = true
  try {
    const url = new URL(origin)
    host = url.hostname
    secure = url.protocol === 'https:'
  } catch {
    return []
  }
  if (!host) return []
  const out: PersonaCookieRecord[] = []
  const seen = new Set<string>()
  for (const pair of value.split(';')) {
    const eq = pair.indexOf('=')
    if (eq <= 0) continue
    const name = pair.slice(0, eq).trim()
    const cookieValue = pair.slice(eq + 1).trim()
    if (seen.has(name) || !admitCustodyCookie(name, cookieValue)) continue
    seen.add(name)
    out.push({
      name,
      value: cookieValue,
      domain: host,
      path: '/',
      httpOnly: true,
      secure,
    })
  }
  return out
}

function serializeCookieHeader(
  cookies: Iterable<readonly [string, string]> | readonly PersonaCookieRecord[],
): string {
  const pairs: string[] = []
  for (const entry of cookies as Iterable<readonly [string, string] | PersonaCookieRecord>) {
    pairs.push('name' in entry ? `${entry.name}=${entry.value}` : `${entry[0]}=${entry[1]}`)
  }
  return pairs.join('; ')
}

export const cookieCodec: CookieCodec = Object.freeze({
  parseSetCookie,
  parseSetCookieRecord,
  readSetCookie,
  parseCookieHeader,
  serializeCookieHeader,
  jarKey,
  merge,
  isTombstone,
  defaultPath,
})

// ---------------------------------------------------------------------------------------------------------------
// Session bundle helpers
// ---------------------------------------------------------------------------------------------------------------

/**
 * Lift a flat (`bundle: undefined`) session into an equivalent composite bundle so overlaying
 * jarred Set-Cookie records keeps the base credential: flat `Cookie` pairs become per-allowlisted-host
 * cookie records (scheme-agnostic, like the flat header), `Bearer`/custom headers become bundle headers.
 */
export function promoteFlatSessionBundle(
  session: MintedPersonaSession,
  allowlist: readonly string[],
  legacyHeaderName?: string | null,
): PersonaCredentialBundle | undefined {
  if (session.bundle) return session.bundle
  if (!session.value) return undefined
  if (session.headerType === 'bearer')
    return { v: 2, headers: { Authorization: `Bearer ${session.value}` } }
  if (session.headerType === 'header') {
    return {
      v: 2,
      headers: { [session.headerName || legacyHeaderName || 'X-Api-Key']: session.value },
    }
  }
  const cookies: PersonaCookieRecord[] = []
  const seenHosts = new Set<string>()
  for (const origin of allowlist) {
    let host: string
    try {
      host = new URL(origin).hostname.toLowerCase()
    } catch {
      continue
    }
    if (!host || seenHosts.has(host)) continue
    seenHosts.add(host)
    for (const record of parseCookieHeader(session.value, origin)) {
      const { secure: _secure, ...flat } = record
      cookies.push(flat)
    }
  }
  return cookies.length ? { v: 2, cookies } : { v: 2, headers: { Cookie: session.value } }
}

/**
 * `Origin` / `Referer` for a credential POST (JSON login / refresh) so framework CSRF origin checks accept it.
 * Operator-configured values (case-insensitive) always win.
 */
export function credentialOriginHeaders(
  url: string,
  explicit?: Record<string, string> | null,
): CustodyHeaderMap {
  const pick = (name: string) =>
    Object.entries(explicit ?? {}).find(([key]) => key.toLowerCase() === name)?.[1]
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return custodyHeaderMap({})
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return custodyHeaderMap({})
  return custodyHeaderMap({
    Origin: pick('origin') ?? parsed.origin,
    Referer: pick('referer') ?? parsed.href,
  })
}

/**
 * Keep a harvested Bearer JWT alongside session cookies: bind it to `origin`'s header bucket
 * (an operator-configured `Authorization` always wins) so building the bundle never drops it.
 */
export function bindBearerToOrigin(
  headersByOrigin: Map<string, Record<string, string>>,
  origin: CanonicalOrigin | null,
  bearerToken: string | null | undefined,
): Map<string, Record<string, string>> {
  if (!bearerToken || !origin) return headersByOrigin
  const existing = headersByOrigin.get(origin) ?? {}
  if (Object.keys(existing).some(name => name.toLowerCase() === 'authorization'))
    return headersByOrigin
  return headersByOrigin.set(origin, { ...existing, Authorization: `Bearer ${bearerToken}` })
}
