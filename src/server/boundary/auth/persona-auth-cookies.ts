/**
 * Persona-auth origin scoping and cookie/session-state plumbing: allowlist host/origin scope checks,
 * `Set-Cookie` parsing, operator-imported session bundles (Playwright storageState / HAR), and post-login
 * browser storage snapshots.
 */

import { type CanonicalOrigin, whenCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { AuthBrowserCookie } from './auth-browser-driver.ts'
import { bundleSecrets, normalizePersonaBundle } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaCredentialBundle,
  PersonaStorageSnapshot,
  PlaywrightStorageState,
} from '../custody/vault.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import { normalizeHostname, registrableDomain } from '../../public-suffix.ts'
import { bearerOf, cookieCodec, promoteFlatSessionBundle } from './auth-credential-codec.ts'
import { recordedCookieAdmitsHost, recordedCookieDomain } from '../../core/http/cookie-scope.ts'

/**
 * Registrable-domain scoping is backed by the vendored Public Suffix List
 * (`public-suffix.ts`). The old hardcoded list treated shared platform tenants
 * (`github.io`, `vercel.app`, `s3.amazonaws.com`) and ccTLD second levels (`com.co`)
 * as registrable domains, which put every sibling tenant in scope.
 */
export function allowedHostnames(allowlist: readonly string[]): string[] {
  const hosts: string[] = []
  for (const origin of allowlist) {
    const url = URL.parse(origin) // a malformed entry names no host; the broker rejects it independently
    if (url !== null) hosts.push(normalizeHostname(url.hostname))
  }
  return hosts
}

export function allowlistOrigins(allowlist: readonly string[]): string[] {
  const origins: string[] = []
  for (const entry of allowlist) {
    const url = URL.parse(entry) // a malformed entry names no origin
    if (url !== null) origins.push(url.origin)
  }
  return origins
}

/**
 * True when `host` is an explicitly allowlisted host or shares the registrable domain
 * of one. Shared/private suffixes (and single-label hosts) never widen scope: an
 * allowlist entry that is itself a suffix matches only that exact host.
 */
export function isHostInScope(host: string, allowlist: readonly string[]): boolean {
  const normalized = normalizeHostname(host)
  if (!normalized) return false
  for (const allowed of allowedHostnames(allowlist)) {
    if (!allowed) continue
    if (normalized === allowed) return true
    const registrable = registrableDomain(allowed)
    if (!registrable) continue
    if (normalized === registrable) return true
    if (normalized.endsWith(`.${registrable}`)) return true
  }
  return false
}

export function isOriginInScope(origin: CanonicalOrigin, allowlist: readonly string[]): boolean {
  try {
    const parsed = new URL(origin)
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return false
    // Credentials are never bound to a URL that smuggles userinfo.
    if (parsed.username || parsed.password) return false
    if (!isHostInScope(parsed.hostname, allowlist)) return false
    // An allowlist entry that names this exact host may be port-bound; a widened
    // registrable-domain match (e.g. clerk.<apex>) carries no port constraint.
    const exactEntries: URL[] = []
    for (const entry of allowlist) {
      const allowed = URL.parse(entry)
      if (allowed && normalizeHostname(allowed.hostname) === normalizeHostname(parsed.hostname))
        exactEntries.push(allowed)
    }
    if (exactEntries.length === 0) return true
    return exactEntries.some(allowed => !allowed.port || allowed.port === parsed.port)
  } catch {
    return false
  }
}

/** True when some allowlist entry parses to exactly `origin` (scheme + host + port); malformed entries never match. */
export function isExactAllowlistedOrigin(
  origin: CanonicalOrigin,
  allowlist: readonly string[],
): boolean {
  return allowlist.some(entry => {
    try {
      return new URL(entry).origin === origin
    } catch {
      return false
    }
  })
}

/** Allowlist-host cookie scope of the credential profiles: some allowlisted host receives a cookie recorded for `domain`. */
export function cookieDomainInAllowlist(domain: string, allowlist: readonly string[]): boolean {
  return allowedHostnames(allowlist).some(allowed => recordedCookieAdmitsHost(domain, allowed))
}

export function buildImportedBundle(params: {
  cookies: PersonaCookieRecord[]
  headersByOrigin: Map<string, Record<string, string>>
  storageByOrigin: Map<string, PersonaStorageSnapshot>
  allowlist: readonly string[]
  /** The origin whose headers and cookies lead the session when it is in scope. */
  fallbackOrigin?: string
}): { session: MintedPersonaSession; origins: string[] } {
  const knownOrigins = allowlistOrigins(params.allowlist)
  const inScope = whenCanonicalOrigin(origin => isOriginInScope(origin, params.allowlist))
  const isAllowedOrigin = (origin: string) => knownOrigins.includes(origin) || inScope(origin)
  const origins = new Set<string>()
  const attachments: NonNullable<PersonaCredentialBundle['attachments']> = []

  const cookies = params.cookies.filter(cookie =>
    cookieDomainInAllowlist(cookie.domain, params.allowlist),
  )

  for (const origin of params.headersByOrigin.keys()) {
    if (isAllowedOrigin(origin)) origins.add(origin)
  }
  for (const origin of params.storageByOrigin.keys()) {
    if (isAllowedOrigin(origin)) origins.add(origin)
  }
  if (!origins.size) {
    // Derive origins from cookie domains + allowlist so a cookie-only import still scopes.
    for (const origin of knownOrigins) {
      const host = new URL(origin).hostname
      if (cookies.some(cookie => recordedCookieAdmitsHost(cookie.domain, host))) origins.add(origin)
    }
  }

  // If an allowlisted origin is covered by imported cookies, register an attachment for it.
  for (const origin of knownOrigins) {
    if (origins.has(origin)) continue
    const host = new URL(origin).hostname
    if (cookies.some(cookie => recordedCookieAdmitsHost(cookie.domain, host))) origins.add(origin)
  }

  for (const origin of origins) {
    const storage = params.storageByOrigin.get(origin)
    const headers = params.headersByOrigin.get(origin)
    attachments.push({
      origin,
      ...(headers && Object.keys(headers).length ? { headers } : {}),
      ...(storage ? { storage: 'both' } : {}),
    })
  }

  const storageByOrigin = Object.fromEntries(
    [...params.storageByOrigin].filter(
      ([origin, storage]) => origins.has(origin) && Object.keys(storage).length > 0,
    ),
  )
  const hasStorage = Object.keys(storageByOrigin).length > 0
  if (!cookies.length && !attachments.some(a => a.headers) && !hasStorage) {
    throw new PersonaAuthError(
      'AUTH_FAILED',
      'Imported session state contains no usable cookies, headers, or storage for the persona allowlist.',
    )
  }

  const orderedOrigins = [...origins]
  const primaryOrigin =
    (params.fallbackOrigin && origins.has(params.fallbackOrigin)
      ? params.fallbackOrigin
      : undefined) ??
    knownOrigins.find(origin => origins.has(origin)) ??
    orderedOrigins[0]
  const pickHeadersForTopLevel = (): Record<string, string> | undefined => {
    if (primaryOrigin) {
      const primaryHdrs = params.headersByOrigin.get(primaryOrigin)
      if (primaryHdrs && Object.keys(primaryHdrs).length) return primaryHdrs
    }
    for (const origin of orderedOrigins) {
      const hdrs = params.headersByOrigin.get(origin)
      if (hdrs && Object.keys(hdrs).length) return hdrs
    }
    return undefined
  }
  const topHeaders = pickHeadersForTopLevel()
  const authorization = topHeaders?.Authorization ?? topHeaders?.authorization
  const bearer = bearerOf(authorization)
  const applicableCookies = primaryOrigin
    ? cookies.filter(cookie =>
        recordedCookieAdmitsHost(cookie.domain, new URL(primaryOrigin).hostname),
      )
    : cookies
  const cookieHeader = cookieCodec.serializeCookieHeader(
    applicableCookies.length ? applicableCookies : cookies,
  )
  const bundle = normalizePersonaBundle({ cookies, storageByOrigin, attachments })
  const firstCustomHeader = topHeaders
    ? Object.entries(topHeaders).find(([k]) => k.toLowerCase() !== 'cookie')
    : undefined
  const headerType: 'cookie' | 'bearer' | 'header' = bearer
    ? 'bearer'
    : cookieHeader
      ? 'cookie'
      : 'header'
  const session: MintedPersonaSession = {
    headerType,
    ...(headerType === 'header' && firstCustomHeader ? { headerName: firstCustomHeader[0] } : {}),
    ...(bearer ? { value: bearer } : { value: cookieHeader || (firstCustomHeader?.[1] ?? '') }),
    adapterUsed: 'import',
    scrubTokens: [...bundleSecrets(bundle)],
    ...(bundle ? { bundle } : {}),
  }
  return { session, origins: orderedOrigins }
}

/** The web storage and IndexedDB `state` holds for each origin in the allowlist's scope. */
export function storageByOriginInScope(
  state: PlaywrightStorageState,
  allowlist: readonly string[],
): Map<string, PersonaStorageSnapshot> {
  const inScope = whenCanonicalOrigin(origin => isOriginInScope(origin, allowlist))
  const mapOf = (pairs: readonly { name: string; value: string }[]) =>
    Object.fromEntries(pairs.map(({ name, value }) => [name, value]))
  const out = new Map<string, PersonaStorageSnapshot>()
  for (const { origin, localStorage, sessionStorage = [], indexedDB = [] } of state.origins) {
    if (!inScope(origin)) continue
    const snapshot: PersonaStorageSnapshot = {
      ...(localStorage.length ? { localStorage: mapOf(localStorage) } : {}),
      ...(sessionStorage.length ? { sessionStorage: mapOf(sessionStorage) } : {}),
      ...(indexedDB.length ? { indexedDB } : {}),
    }
    if (Object.keys(snapshot).length > 0) out.set(origin, snapshot)
  }
  return out
}

/**
 * What is known of the origins a cookie belongs to: a jar or a `Set-Cookie` recorded its scope, or it is a pair of a
 * pasted `Cookie` request header, which names no origin at all (RFC 6265 §5.4).
 */
export type CookieOriginScope =
  | { readonly kind: 'observed'; readonly domain: string; readonly hostOnly: boolean }
  | { readonly kind: 'unobserved_request_pair' }

/**
 * The records of one cookie under its scope: an observed one keeps exactly the domain it was recorded with; an
 * unobserved pair is host-only on every host of `allowlist` and on no other, like a flat session (`promoteFlatSessionBundle`).
 */
export function cookieRecordsInScope(
  cookie: Omit<PersonaCookieRecord, 'domain'>,
  scope: CookieOriginScope,
  allowlist: readonly string[],
): PersonaCookieRecord[] {
  switch (scope.kind) {
    case 'observed':
      return [{ ...cookie, domain: recordedCookieDomain(scope.domain, scope.hostOnly) }]
    case 'unobserved_request_pair': {
      const value = cookieCodec.serializeCookieHeader([[cookie.name, cookie.value]])
      const flat = { headerType: 'cookie', value, adapterUsed: 'imported' } as const
      return promoteFlatSessionBundle(flat, allowlist)?.cookies ?? []
    }
    default:
      return assertNever(scope)
  }
}

const observedScopeOf = (domain: string): CookieOriginScope => ({
  kind: 'observed',
  domain: domain.startsWith('.') ? domain.slice(1) : domain,
  hostOnly: !domain.startsWith('.'),
})

/** Browser-context cookies (named, valued, domain-bound only) as persisted `PersonaCookieRecord`s. */
export function personaCookieRecords(cookies: readonly AuthBrowserCookie[]): PersonaCookieRecord[] {
  const records: PersonaCookieRecord[] = []
  for (const c of cookies) {
    if (!c.name || !c.value || !c.domain) continue
    const record = {
      name: c.name,
      value: c.value,
      path: c.path ?? '/',
      ...(c.httpOnly ? { httpOnly: true } : {}),
      ...(c.secure ? { secure: true } : {}),
      ...(c.sameSite ? { sameSite: c.sameSite } : {}),
      ...(typeof c.partitionKey === 'string'
        ? { partitioned: true, partitionKey: c.partitionKey }
        : {}),
      ...(typeof c.expires === 'number' && c.expires > 0
        ? { expires: Math.floor(c.expires * 1000) }
        : {}),
    }
    records.push(...cookieRecordsInScope(record, observedScopeOf(c.domain), []))
  }
  return records
}
