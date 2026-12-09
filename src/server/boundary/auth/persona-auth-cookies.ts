/**
 * Persona-auth origin scoping and cookie/session-state plumbing: allowlist host/origin scope checks,
 * `Set-Cookie` parsing, operator-imported session bundles (Playwright storageState / HAR), and post-login
 * browser storage snapshots.
 */

import { bundleSecrets, normalizePersonaBundle } from '../custody/vault.ts'
import type {
  MintedPersonaSession,
  PersonaCookieRecord,
  PersonaCredentialBundle,
  PersonaStorageSnapshot,
} from '../custody/vault.ts'
import { PersonaAuthError } from './persona-auth-types.ts'
import type { PlaywrightFormCookie, PlaywrightFormPage } from './persona-auth-types.ts'
import { isPublicSuffixHost, normalizeHostname, registrableDomain } from '../../public-suffix.ts'
import { mergeBundleCookies, parseSetCookieLine } from './persona-cookie-jar.ts'

/**
 * Registrable-domain scoping is backed by the vendored Public Suffix List
 * (`public-suffix.ts`). The old hardcoded list treated shared platform tenants
 * (`github.io`, `vercel.app`, `s3.amazonaws.com`) and ccTLD second levels (`com.co`)
 * as registrable domains, which put every sibling tenant in scope.
 */
export function allowedHostnames(allowlist: readonly string[]): string[] {
  const hosts: string[] = []
  for (const origin of allowlist) {
    try {
      hosts.push(normalizeHostname(new URL(origin).hostname))
    } catch {
      // Ignore malformed allowlist entries; the broker rejects them independently.
    }
  }
  return hosts
}

export function allowlistOrigins(allowlist: readonly string[]): string[] {
  const origins: string[] = []
  for (const entry of allowlist) {
    try {
      origins.push(new URL(entry).origin)
    } catch {
      // Ignore malformed allowlist entries.
    }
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

export function isOriginInScope(origin: string, allowlist: readonly string[]): boolean {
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
      try {
        const allowed = new URL(entry)
        if (normalizeHostname(allowed.hostname) === normalizeHostname(parsed.hostname))
          exactEntries.push(allowed)
      } catch {
        // Ignore malformed entries.
      }
    }
    if (exactEntries.length === 0) return true
    return exactEntries.some(allowed => !allowed.port || allowed.port === parsed.port)
  } catch {
    return false
  }
}

/** True when some allowlist entry parses to exactly `origin` (scheme + host + port); malformed entries never match. */
export function isExactAllowlistedOrigin(origin: string, allowlist: readonly string[]): boolean {
  return allowlist.some(entry => {
    try {
      return new URL(entry).origin === origin
    } catch {
      return false
    }
  })
}

function setCookieLines(headers: Headers): string[] {
  const lines = typeof headers.getSetCookie === 'function' ? headers.getSetCookie() : []
  if (lines.length) return lines
  // Split a combined Set-Cookie header while preserving `Expires=Day, DD Mon YYYY` commas.
  return headers.get('set-cookie')?.split(/,(?=\s*[^;=,\s]+=)/g) ?? []
}

/**
 * Every `Set-Cookie` record a response at `url` may legitimately set, parsed by the shared
 * `parseSetCookieLine` jar codec: deletions (`name=`, `Max-Age<=0`, past `Expires`) stay tombstones so
 * `mergeBundleCookies` removes the jarred match, same-name cookies on distinct paths stay distinct, and
 * `Secure` cookies over plain HTTP or foreign/public-suffix `Domain=` attributes are rejected (RFC 6265 §5.3).
 */
export function readSetCookieRecords(headers: Headers, url: URL): PersonaCookieRecord[] {
  const host = url.hostname.toLowerCase()
  const records: PersonaCookieRecord[] = []
  for (const line of setCookieLines(headers)) {
    const cookie = parseSetCookieLine(line, url)
    if (!cookie || (cookie.secure && url.protocol !== 'https:')) continue
    if (
      cookie.domain !== host &&
      (!host.endsWith(`.${cookie.domain}`) || isPublicSuffixHost(cookie.domain))
    )
      continue
    records.push(cookie)
  }
  return records
}

/** Live (non-deleted) cookies a response at `url` sets, keyed by name/domain/path rather than collapsed by name. */
export function extractSetCookies(headers: Headers, url: URL): PersonaCookieRecord[] {
  return mergeBundleCookies(undefined, readSetCookieRecords(headers, url))?.cookies ?? []
}

/** Value of the live `name` cookie scoped closest to the root path (`/` beats `/api`). */
export function setCookieValue(
  cookies: readonly PersonaCookieRecord[],
  name: string,
): string | undefined {
  const matches = cookies.filter(cookie => cookie.name === name)
  return matches.sort((a, b) => a.path.length - b.path.length)[0]?.value
}

export function cookiesToHeader(cookies: ReadonlyMap<string, string>): string {
  return [...cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
}

export function storageStateCookieToRecord(raw: unknown): PersonaCookieRecord | null {
  if (!raw || typeof raw !== 'object') return null
  const rec = raw as Record<string, unknown>
  if (typeof rec.name !== 'string' || typeof rec.value !== 'string') return null
  if (typeof rec.domain !== 'string' || !rec.domain) return null
  const rawExpires =
    typeof rec.expires === 'number' && Number.isFinite(rec.expires) ? rec.expires : undefined
  return {
    name: rec.name,
    value: rec.value,
    domain: rec.domain,
    path: typeof rec.path === 'string' && rec.path.startsWith('/') ? rec.path : '/',
    ...(rec.httpOnly === true ? { httpOnly: true } : {}),
    ...(rec.secure === true ? { secure: true } : {}),
    ...(rec.sameSite === 'Strict' || rec.sameSite === 'Lax' || rec.sameSite === 'None'
      ? { sameSite: rec.sameSite }
      : {}),
    // Playwright storageState uses seconds; be tolerant of millisecond input.
    ...(rawExpires && rawExpires > 0
      ? { expires: rawExpires < 1e12 ? Math.floor(rawExpires * 1000) : Math.floor(rawExpires) }
      : {}),
  }
}

function cookieDomainAllowed(domain: string, allowlist: readonly string[]): boolean {
  const host = domain.replace(/^\.+/, '').toLowerCase()
  if (!host) return false
  return allowedHostnames(allowlist).some(
    allowed => allowed === host || allowed.endsWith(`.${host}`),
  )
}

export function buildImportedBundle(params: {
  cookies: PersonaCookieRecord[]
  headersByOrigin: Map<string, Record<string, string>>
  storageByOrigin: Map<string, PersonaStorageSnapshot>
  allowlist: readonly string[]
  /** Browser-captured cookies are already context-scoped; bind unmatched mock/edge domains here. */
  fallbackOrigin?: string
}): { session: MintedPersonaSession; origins: string[] } {
  const knownOrigins = allowlistOrigins(params.allowlist)
  const isAllowedOrigin = (origin: string) =>
    knownOrigins.includes(origin) || isOriginInScope(origin, params.allowlist)
  const origins = new Set<string>()
  const attachments: NonNullable<PersonaCredentialBundle['attachments']> = []

  let cookies = params.cookies.filter(cookie =>
    cookieDomainAllowed(cookie.domain, params.allowlist),
  )
  if (
    !cookies.length &&
    params.cookies.length &&
    params.fallbackOrigin &&
    isAllowedOrigin(params.fallbackOrigin)
  ) {
    const fallbackHost = new URL(params.fallbackOrigin).hostname
    cookies = params.cookies.map(cookie => ({ ...cookie, domain: fallbackHost }))
    origins.add(params.fallbackOrigin)
  }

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
      if (cookies.some(cookie => host === cookie.domain || host.endsWith(`.${cookie.domain}`)))
        origins.add(origin)
    }
  }

  // If an allowlisted origin is covered by imported cookies, register an attachment for it.
  for (const origin of knownOrigins) {
    if (origins.has(origin)) continue
    const host = new URL(origin).hostname
    if (cookies.some(cookie => host === cookie.domain || host.endsWith(`.${cookie.domain}`)))
      origins.add(origin)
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

  const storageByOrigin: Record<string, PersonaStorageSnapshot> = {}
  const storageOrigins: string[] = []
  for (const [origin, snapshot] of params.storageByOrigin) {
    if (!origins.has(origin)) continue
    const perOrigin: PersonaStorageSnapshot = {}
    if (snapshot.localStorage && Object.keys(snapshot.localStorage).length) {
      perOrigin.localStorage = { ...snapshot.localStorage }
    }
    if (snapshot.sessionStorage && Object.keys(snapshot.sessionStorage).length) {
      perOrigin.sessionStorage = { ...snapshot.sessionStorage }
    }
    if (perOrigin.localStorage || perOrigin.sessionStorage) {
      storageByOrigin[origin] = perOrigin
      storageOrigins.push(origin)
    }
  }

  const hasStorage = storageOrigins.length > 0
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
  const bearer = authorization?.replace(/^Bearer\s+/i, '').trim()
  const applicableCookies = primaryOrigin
    ? cookies.filter(cookie => {
        const host = new URL(primaryOrigin).hostname
        return host === cookie.domain || host.endsWith(`.${cookie.domain}`)
      })
    : cookies
  const cookieHeader = (applicableCookies.length ? applicableCookies : cookies)
    .map(cookie => `${cookie.name}=${cookie.value}`)
    .join('; ')
  const primaryStorage = primaryOrigin ? storageByOrigin[primaryOrigin] : undefined
  const fallbackStorage =
    primaryStorage ?? (storageOrigins[0] ? storageByOrigin[storageOrigins[0]] : undefined)
  const bundle = normalizePersonaBundle({
    cookies,
    ...(hasStorage
      ? {
          ...(fallbackStorage ? { storage: fallbackStorage } : {}),
          storageOrigins,
          storageByOrigin,
        }
      : {}),
    attachments,
  })
  const firstCustomHeader = topHeaders
    ? Object.entries(topHeaders).find(([k]) => k.toLowerCase() !== 'cookie')
    : undefined
  const headerType: 'cookie' | 'bearer' | 'header' = bearer
    ? 'bearer'
    : cookieHeader
      ? 'cookie'
      : firstCustomHeader
        ? 'header'
        : 'cookie'
  const session: MintedPersonaSession = {
    headerType,
    ...(headerType === 'header' && firstCustomHeader ? { headerName: firstCustomHeader[0] } : {}),
    ...(bearer
      ? { value: bearer }
      : { value: cookieHeader || firstCustomHeader?.[1] || 'imported-session-state' }),
    adapterUsed: 'import',
    scrubTokens: [...bundleSecrets(bundle)],
    ...(bundle ? { bundle } : {}),
  }
  return { session, origins: orderedOrigins }
}

/** Capture localStorage/sessionStorage for the final (allowlisted) page origin. */
export async function captureStorageSnapshot(
  page: PlaywrightFormPage,
  allowlist: readonly string[],
): Promise<Map<string, PersonaStorageSnapshot>> {
  const out = new Map<string, PersonaStorageSnapshot>()
  let origin: string | null = null
  try {
    origin = new URL(page.url()).origin
  } catch {
    return out
  }
  if (!origin || !isOriginInScope(origin, allowlist)) return out
  try {
    const captured = (await page.evaluate(() => {
      const read = (store: Storage) => {
        const values: Record<string, string> = {}
        for (let i = 0; i < store.length && i < 128; i += 1) {
          const key = store.key(i)
          if (key) values[key] = store.getItem(key) ?? ''
        }
        return values
      }
      const local = (() => {
        try {
          return read(window.localStorage)
        } catch {
          return {}
        }
      })()
      const session = (() => {
        try {
          return read(window.sessionStorage)
        } catch {
          return {}
        }
      })()
      return { localStorage: local, sessionStorage: session }
    })) as { localStorage?: unknown; sessionStorage?: unknown } | null
    if (!captured || typeof captured !== 'object') return out
    const local =
      captured.localStorage && typeof captured.localStorage === 'object'
        ? (captured.localStorage as Record<string, string>)
        : {}
    const session =
      captured.sessionStorage && typeof captured.sessionStorage === 'object'
        ? (captured.sessionStorage as Record<string, string>)
        : {}
    if (Object.keys(local).length || Object.keys(session).length) {
      out.set(origin, {
        ...(Object.keys(local).length ? { localStorage: local } : {}),
        ...(Object.keys(session).length ? { sessionStorage: session } : {}),
      })
    }
  } catch {
    // Storage access can fail on opaque origins; a cookie-only bundle remains valid.
  }
  return out
}

/** Browser-context cookies (named, valued, domain-bound only) as persisted `PersonaCookieRecord`s. */
export function personaCookieRecords(
  cookies: readonly PlaywrightFormCookie[],
): PersonaCookieRecord[] {
  const records: PersonaCookieRecord[] = []
  for (const c of cookies) {
    if (!c.name || !c.value || !c.domain) continue
    records.push({
      name: c.name,
      value: c.value,
      domain: c.domain,
      path: c.path ?? '/',
      ...(c.httpOnly ? { httpOnly: true } : {}),
      ...(c.secure ? { secure: true } : {}),
      ...(c.sameSite ? { sameSite: c.sameSite } : {}),
      ...(typeof c.expires === 'number' && c.expires > 0
        ? { expires: Math.floor(c.expires * 1000) }
        : {}),
    })
  }
  return records
}
