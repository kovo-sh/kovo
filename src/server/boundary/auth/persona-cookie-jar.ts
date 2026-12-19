/**
 * Persona cookie-jar primitives shared by `PersonaSessionCloneImpl` and the login adapters.
 *
 * - `parseSetCookieLine` records deletions (`name=`, `Max-Age<=0`, past `Expires`) as tombstones
 *   instead of dropping them, so a server-side logout/rotation masks the stale bundle cookie.
 * - `mergeBundleCookies` applies tombstones as removals and never emits them.
 * - `promoteFlatSessionBundle` lifts a flat `Cookie` / `Bearer` / custom-header session into an
 *   equivalent composite bundle so a Set-Cookie overlay never drops the base credential.
 */
import type { MintedPersonaSession, PersonaCookieRecord, PersonaCredentialBundle } from '../custody/vault.ts'
import { custodyHeaderMap, defaultCookiePath, type CustodyHeaderMap } from '../custody/vault-bundle.ts'
import { isPublicSuffixHost } from '../../public-suffix.ts'
import { canonicalCookieDomain, cookieDomainMatchesHost } from '../../core/http/cookie-scope.ts'
import {
  setCookieAttributes,
  setCookieDomain,
  setCookieExpiresAt,
  setCookiePrefixAdmits,
} from '../../core/http/html-wire-codec.ts'

const COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

/** True when a jar record represents a deleted/expired cookie (`value === ''` or `expires` in the past). */
export function isCookieTombstone(cookie: PersonaCookieRecord, nowMs = Date.now()): boolean {
  if (cookie.value === '') return true
  return typeof cookie.expires === 'number' && Number.isFinite(cookie.expires) && cookie.expires <= nowMs
}

function cookieJarKey(cookie: PersonaCookieRecord): string {
  return `${cookie.name}\0${canonicalCookieDomain(cookie.domain)}\0${cookie.path}`
}

/** Overlay `cookies` onto `bundle.cookies` (later wins by name/domain/path); tombstones remove the match. */
export function mergeBundleCookies(
  bundle: PersonaCredentialBundle | undefined,
  cookies: readonly PersonaCookieRecord[],
): PersonaCredentialBundle | undefined {
  const merged = new Map<string, PersonaCookieRecord>()
  for (const cookie of bundle?.cookies ?? []) merged.set(cookieJarKey(cookie), cookie)
  const now = Date.now()
  for (const cookie of cookies) {
    if (isCookieTombstone(cookie, now)) merged.delete(cookieJarKey(cookie))
    else merged.set(cookieJarKey(cookie), cookie)
  }
  const all = [...merged.values()]
  if (!bundle && !all.length) return undefined
  const { cookies: _prior, ...rest } = bundle ?? {}
  return { ...rest, v: 2, ...(all.length ? { cookies: all } : {}) }
}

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
  /** Epoch-ms expiry (Max-Age wins over Expires in either order); `undefined` = session cookie. */
  expiresAt: number | undefined
  /** True when Max-Age <= 0 or the effective expiry is already past (a server-side deletion). */
  expired: boolean
}

/**
 * Parse one `Set-Cookie` line received from `requestUrl` through the shared RFC 6265 codec (`html-wire-codec.ts`, the
 * one line / `Domain` / expiry / prefix grammar the host fact log reads too). Returns `null` for a malformed name/value,
 * a `__Host-` / `__Secure-` prefix violation, or a `Domain` the user agent must ignore (RFC 6265 §5.3 steps 5-6): an
 * invalid or foreign domain, or a public suffix other than the request host itself (which degrades to host-only).
 */
export function parseSetCookie(line: string, requestUrl: URL, now = Date.now()): ParsedSetCookie | null {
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
    sameSiteAttr === 'strict' ? 'Strict' : sameSiteAttr === 'lax' ? 'Lax' : sameSiteAttr === 'none' ? 'None' : undefined
  const [secure, httpOnly] = [attributes.has('secure'), attributes.has('httponly')]
  const host = requestUrl.hostname.toLowerCase()
  let hostOnly = domainAttr === undefined
  // `localhost` is not a registry suffix: `Domain=localhost` keeps sharing across `*.localhost` authorized labs.
  if (domainAttr !== undefined && domainAttr !== 'localhost' && isPublicSuffixHost(domainAttr)) {
    if (domainAttr !== host) return null
    hostOnly = true
  }
  if (domainAttr !== undefined && !cookieDomainMatchesHost(domainAttr, host)) return null
  const expiresAt = setCookieExpiresAt(cookie, now)
  return {
    name,
    value,
    hostOnly,
    domain: hostOnly ? host : domainAttr!,
    path,
    secure,
    httpOnly,
    sameSite,
    expiresAt,
    expired: expiresAt !== undefined && expiresAt <= now,
  }
}

/**
 * Parse one `Set-Cookie` line scoped to `origin`. Deletions return a tombstone (`value: ''`,
 * `expires: 0`) rather than `null` so callers can mask the previously jarred cookie.
 */
export function parseSetCookieLine(line: string, origin: URL): PersonaCookieRecord | null {
  const parsed = parseSetCookie(line, origin)
  if (!parsed) return null
  // RFC 6265 §5.2.4: an omitted or non-absolute `Path` falls back to the request path's directory.
  const base = { name: parsed.name, domain: parsed.domain, path: parsed.path ?? defaultCookiePath(origin.pathname) }
  if (!parsed.value || parsed.expired) return { ...base, value: '', expires: 0 }
  return {
    ...base,
    value: parsed.value,
    ...(parsed.httpOnly ? { httpOnly: true } : {}),
    ...(parsed.secure ? { secure: true } : {}),
    ...(parsed.sameSite ? { sameSite: parsed.sameSite } : {}),
    // EXP-B3A: custody observed this raw `Set-Cookie`, so an absent attribute is attested `'omitted'`; browsers reject a
    // `SameSite=None` cookie without `Secure` outright, so that one stays unattested.
    ...(parsed.sameSite === 'None' && !parsed.secure ? {} : { issuedSameSite: parsed.sameSite ?? 'omitted' }),
    ...(parsed.expiresAt !== undefined ? { expires: parsed.expiresAt } : {}),
  }
}

/**
 * Parse a raw `Cookie:` header secret into Playwright-compatible cookie records scoped to one
 * origin. A cookie-auth persona stores the header verbatim (`sid=abc; theme=dark`); a pooled browser
 * context needs individual HttpOnly cookies, not a header it is forbidden to forward.
 */
export function cookieRecordsFromHeader(
  cookieHeader: string | null | undefined,
  origin: string,
): PersonaCookieRecord[] {
  if (!cookieHeader || typeof cookieHeader !== 'string') return []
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
  for (const pair of cookieHeader.split(';').slice(0, 32)) {
    const eq = pair.indexOf('=')
    if (eq <= 0) continue
    const name = pair.slice(0, eq).trim()
    const value = pair.slice(eq + 1).trim()
    if (!name || !COOKIE_NAME_RE.test(name) || /[\r\n\0;]/.test(value)) continue
    if (seen.has(name)) continue
    seen.add(name)
    out.push({
      name: name.slice(0, 256),
      value: value.slice(0, 4096),
      domain: host,
      path: '/',
      httpOnly: true,
      secure,
    })
  }
  return out
}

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
  if (session.headerType === 'bearer') return { v: 2, headers: { Authorization: `Bearer ${session.value}` } }
  if (session.headerType === 'header') {
    return { v: 2, headers: { [session.headerName || legacyHeaderName || 'X-Api-Key']: session.value } }
  }
  const cookies: PersonaCookieRecord[] = []
  const seenHosts = new Set<string>()
  for (const origin of allowlist) {
    let host: string
    try { host = new URL(origin).hostname.toLowerCase() } catch { continue }
    if (!host || seenHosts.has(host)) continue
    seenHosts.add(host)
    for (const record of cookieRecordsFromHeader(session.value, origin)) {
      const { secure: _secure, ...flat } = record
      cookies.push(flat)
    }
  }
  return cookies.length ? { v: 2, cookies } : { v: 2, headers: { Cookie: session.value } }
}

/**
 * `Origin` / `Referer` for a credential POST (JSON login / refresh) so NextAuth / tRPC / Next.js
 * CSRF origin checks accept it. Operator-configured values (case-insensitive) always win.
 */
export function credentialOriginHeaders(url: string, explicit?: Record<string, string> | null): CustodyHeaderMap {
  const pick = (name: string) => Object.entries(explicit ?? {}).find(([key]) => key.toLowerCase() === name)?.[1]
  let parsed: URL
  try { parsed = new URL(url) } catch { return custodyHeaderMap({}) }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return custodyHeaderMap({})
  return custodyHeaderMap({ Origin: pick('origin') ?? parsed.origin, Referer: pick('referer') ?? parsed.href })
}

/**
 * Keep a harvested Bearer JWT alongside session cookies: bind it to `origin`'s header bucket
 * (an operator-configured `Authorization` always wins) so building the bundle never drops it.
 */
export function bindBearerToOrigin(
  headersByOrigin: Map<string, Record<string, string>>,
  origin: string | null,
  bearerToken: string | null | undefined,
): Map<string, Record<string, string>> {
  if (!bearerToken || !origin) return headersByOrigin
  const existing = headersByOrigin.get(origin) ?? {}
  if (Object.keys(existing).some(name => name.toLowerCase() === 'authorization')) return headersByOrigin
  return headersByOrigin.set(origin, { ...existing, Authorization: `Bearer ${bearerToken}` })
}
