import {
  cookieSlotDomain,
  recordedCookieAdmitsHost,
  recordedCookieDomain,
} from '../../core/http/cookie-scope.ts'
import { hasFieldValueCtl, isHttpToken } from '../../core/http/field-syntax.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  isLoopbackLiteral,
  secureLabAppOf,
  type CanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import { isIpLiteralHost } from '../../public-suffix.ts'
import type { SignInHeaderCustody } from './custody-manifest-schema.ts'
import { admitSessionSnapshot } from './persona-session-snapshot-budget.ts'
import { canonicalOrigin, normalizeOriginIndexedDb } from './persona-session-snapshot.ts'
import type { ObservedCustodyManifest, PlaywrightIndexedDb } from './vault-types.ts'

/**
 * W3C Secure Contexts "potentially trustworthy" origin for cookie `Secure` / `SameSite=None` semantics: `https:`, or
 * plain `http:` on a loopback literal host (`localhost`, `127.0.0.0/8`, `[::1]`) or a lab's secure name
 * (`secureLabAppOf`), where Chromium stores `Secure` cookies and attaches `SameSite=None; Secure` cookies to cross-site
 * requests. Any other `http:` (RFC1918, another `*.localhost` name, DNS names that merely resolve to loopback) is never
 * trustworthy. The ONE predicate shared by cookie capture
 * (`cookieCodec.readSetCookie`), HTTP replay (`frameForSessionOrigin`) and browser seeding (`filterCookiesForOrigin`,
 * `pageCookieOf`), so a cookie the vault keeps is attached identically in HTTP and browser modes.
 */
export function isTrustworthyCookieOrigin(url: URL): boolean {
  if (url.protocol === 'https:') return true
  if (url.protocol !== 'http:') return false
  return isLoopbackLiteral(url.hostname) || secureLabAppOf(url.hostname) !== null
}

/** A single cookie captured for a persona session (including `HttpOnly` cookies). */
export interface PersonaCookieRecord {
  name: string
  value: string
  /** Cookie scope: `.example.com` when issued with a `Domain` attribute, the bare issuing host when host-only. */
  domain: string
  path: string
  httpOnly?: boolean
  secure?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  /**
   * EXP-B3A: the `SameSite` attribute custody saw on the cookie's own raw `Set-Cookie` (`'omitted'` = no attribute).
   * Set only from recorded wire (the persona login jar, or a browser sign-in's captured exchanges); a browser jar alone
   * cannot tell an omitted attribute from a default and leaves it unset (unattested). `sameSite` above stays the browser
   * attachment value.
   */
  issuedSameSite?: 'Strict' | 'Lax' | 'None' | 'omitted'
  /** Issued with CHIPS `Partitioned`: a browser keys it to the top-level site it was set under. */
  partitioned?: boolean
  /** That top-level site, when a browser jar reported it; absent when custody only saw the `Set-Cookie` line. */
  partitionKey?: string
  /** Epoch milliseconds; omitted for session cookies. */
  expires?: number
}

declare const cookieSlotKeyBrand: unique symbol
/** Which cookie a jar holds: name, scope (host-only and `Domain` never collide), path and CHIPS partition. */
export type CookieSlotKey = string & { readonly [cookieSlotKeyBrand]: true }

/** The one mint of a {@link CookieSlotKey}. A plain, a `Partitioned`, and two differently keyed cookies are all apart. */
export function cookieSlotKey(
  cookie: Pick<PersonaCookieRecord, 'name' | 'domain' | 'path' | 'partitioned' | 'partitionKey'>,
): CookieSlotKey {
  const partition = cookie.partitionKey ?? cookie.partitioned === true
  const slot = [cookie.name, cookieSlotDomain(cookie.domain), cookie.path, partition]
  return JSON.stringify(slot) as CookieSlotKey
}

/**
 * Per-origin attachment rule. `origin` is an exact origin (`https://app.example.com`) or a
 * scheme-scoped subdomain glob (`https://*.example.com`). When a bundle declares attachments,
 * only matching rules receive the bundle's default headers/cookies; unrelated sibling origins
 * (for example a bare `api.` host when only `app.` is mapped) receive nothing.
 */
export interface PersonaOriginAttachment {
  origin: string
  /** Restrict cookie attachment to these names (case-sensitive). Defaults to every applicable cookie. */
  cookies?: string[]
  /** Extra or overriding headers for this origin (tenant/org/CSRF/…). Read-only once declared. */
  headers?: HeaderBag
  /** Storage hydration mode for this origin. `false` disables storage for it. */
  storage?: 'local' | 'session' | 'both' | false
}

export interface PersonaStorageSnapshot {
  localStorage?: Record<string, string>
  sessionStorage?: Record<string, string>
  indexedDB?: readonly PlaywrightIndexedDb[]
}

/**
 * Composite credential bundle: the v6 identity shape that can hold cookies (incl. `HttpOnly`),
 * headers, browser storage, and per-origin attachment rules at the same time. The legacy
 * single `headerType`/`value` fields remain authoritative for plain cookie/bearer/header personas.
 */
export interface PersonaCredentialBundle {
  v?: 2
  cookies?: PersonaCookieRecord[]
  /** Default headers for every attached origin; read-only once declared (frames copy, never alias). */
  headers?: HeaderBag
  attachments?: PersonaOriginAttachment[]
  /** Web storage per exact origin, so sibling origins never clobber same-named keys. */
  storageByOrigin?: Record<string, PersonaStorageSnapshot>
}

/** Headers, scoped cookies, and storage that may be attached to one origin. */
export interface PersonaCredentialFrame {
  /** Read-only once framed: a layer that adds headers builds a new frame. */
  headers: NonNullable<HeaderBag>
  cookies: PersonaCookieRecord[]
  storage: PersonaStorageSnapshot | null
}

/** A user of a sign-in service, as the claims of its tokens name them (RFC 7519 §4.1.1 and §4.1.2). */
export interface TokenHolder {
  readonly issuer: string
  readonly subject: string
}

export interface MintedPersonaSession {
  headerType: 'cookie' | 'bearer' | 'header'
  headerName?: string | undefined
  value: string
  /** `undefined` = no known expiry (JSON persistence drops it). */
  expiresAt?: number | undefined
  adapterUsed: string
  /**
   * Additional sensitive tokens associated with this persona's login session
   * (e.g., __client cookie, refresh tokens, and historical rotated JWTs) so
   * personaSecrets() always scrubs them even across fresh Store reads.
   * Stored ONLY in this 0600 host file, never in SQLite or PublicPersona.
   */
  scrubTokens?: string[]
  /** Composite v6 credential bundle (cookies + headers + storage + per-origin rules). */
  bundle?: PersonaCredentialBundle
  /** Host credential-login capture custody (`signInCustodyManifest`): minter tuples only, never a value. */
  custodyManifest?: ObservedCustodyManifest
  /**
   * The headers of `bundle` a browser sign-in qualified as credentials, and their retired values. Host file only.
   * `undefined` = the sign-in qualified none.
   */
  headerCustody?: SignInHeaderCustody | undefined
  /**
   * Who the sign-in named, for a lab whose gateway takes the tokens of one user alone (`lab-gateway.ts`). Absent: nobody, or it
   * cannot be told, and then no token goes there.
   */
  signedInAs?: TokenHolder | undefined
  /** When the session file was written; `undefined` = not known. */
  updatedAt?: number | undefined
  /** Live pool generation last served to a cloned worker session (runtime-only, not persisted). */
  generation?: number
}

/** True when a minted session is absent or its `expiresAt` is at or past `nowMs + skewMs`. */
export function isSessionExpired(
  session: MintedPersonaSession | null | undefined,
  nowMs = Date.now(),
  skewMs = 5_000,
): boolean {
  if (!session) return true
  if (
    typeof session.expiresAt !== 'number' ||
    !Number.isFinite(session.expiresAt) ||
    session.expiresAt <= 0
  ) {
    return false
  }
  return session.expiresAt <= nowMs + Math.max(0, skewMs)
}

/** Headers a caller may never smuggle through a credential bundle. */
const UNSAFE_BUNDLE_HEADERS: Readonly<Record<string, true>> = {
  host: true,
  'content-length': true,
  connection: true,
  'transfer-encoding': true,
  upgrade: true,
  'keep-alive': true,
  te: true,
  trailer: true,
  'proxy-authorization': true,
  'proxy-connection': true,
}

// @syntactic-regex: rfc RFC 6265 §5.2 cookie-name: visible ASCII but `;` and `=`, so `app[session]` is a name
const COOKIE_NAME_RE = /^[!-:<>-~]+$/

/** The one cookie-name grammar of persona custody. */
export function isCustodyCookieName(name: string): boolean {
  return COOKIE_NAME_RE.test(name)
}

type EntryRejection = 'invalid_name' | 'invalid_value' | 'connection_header'

/** Report an entry custody refuses. An off-grammar name may itself hold a pasted credential, so it is never logged. */
function reportRejectedEntry(
  kind: 'cookie' | 'header',
  name: string,
  reason: EntryRejection,
): void {
  console.warn(
    JSON.stringify({
      type: 'custody.entry.rejected',
      kind,
      reason,
      ...(reason === 'invalid_name' ? {} : { name }),
    }),
  )
}

/**
 * Whether custody keeps a cookie pair. It is kept whole at any length or, off the RFC 6265 grammar, refused with a
 * warning that never carries the value. Size is bounded once, for the whole snapshot (`admitSessionSnapshot`).
 */
export function admitCustodyCookie(name: string, value: string): boolean {
  const reason: EntryRejection | null = !isCustodyCookieName(name)
    ? 'invalid_name'
    : hasFieldValueCtl(value) || value.includes(';')
      ? 'invalid_value'
      : null
  if (reason === null) return true
  reportRejectedEntry('cookie', name, reason)
  return false
}

function cleanHostDomain(domain: string): string | null {
  const raw = domain.trim().toLowerCase().replace(/^\.+/, '')
  if (!raw || raw.length > 253) return null
  if (raw.includes(':')) {
    const address = raw.startsWith('[') && raw.endsWith(']') ? raw.slice(1, -1) : raw
    const url = `http://[${address}]`
    // The bracketed, compressed form `URL.hostname` gives, so it compares equal to a request host.
    return isIpLiteralHost(address) && URL.canParse(url) ? new URL(url).hostname : null
  }
  if (!/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(raw)) return null
  if (raw.includes('..')) return null
  return raw
}

/** A validated recorded cookie domain, its leading-dot `Domain` scope kept; `null` when it is no hostname. */
export function cleanCookieDomain(raw: string): string | null {
  const host = cleanHostDomain(raw)
  return host === null ? null : recordedCookieDomain(host, !raw.trim().startsWith('.'))
}

export const isIssuedSameSite = (
  v: unknown,
): v is NonNullable<PersonaCookieRecord['issuedSameSite']> =>
  v === 'Strict' || v === 'Lax' || v === 'None' || v === 'omitted'

function sanitizeCookieRecords(input: unknown): PersonaCookieRecord[] {
  if (!Array.isArray(input)) return []
  const out: PersonaCookieRecord[] = []
  const seen = new Set<CookieSlotKey>()
  for (const entry of input) {
    if (!entry || typeof entry !== 'object') continue
    const rec = entry as Partial<PersonaCookieRecord>
    if (typeof rec.name !== 'string' || typeof rec.value !== 'string') continue
    if (!admitCustodyCookie(rec.name, rec.value)) continue
    const domain = typeof rec.domain === 'string' ? cleanCookieDomain(rec.domain) : null
    if (!domain) continue
    const path =
      typeof rec.path === 'string' && rec.path.startsWith('/') && !/[\r\n;]/.test(rec.path)
        ? rec.path
        : '/'
    const partition = {
      ...(rec.partitioned === true ? { partitioned: true } : {}),
      ...(typeof rec.partitionKey === 'string' ? { partitionKey: rec.partitionKey } : {}),
    }
    const key = cookieSlotKey({ name: rec.name, domain, path, ...partition })
    if (seen.has(key)) continue
    seen.add(key)
    out.push({
      name: rec.name,
      value: rec.value,
      domain,
      path,
      ...(rec.httpOnly === true ? { httpOnly: true } : {}),
      ...(rec.secure === true ? { secure: true } : {}),
      ...(rec.sameSite === 'Strict' || rec.sameSite === 'Lax' || rec.sameSite === 'None'
        ? { sameSite: rec.sameSite }
        : {}),
      ...(isIssuedSameSite(rec.issuedSameSite) ? { issuedSameSite: rec.issuedSameSite } : {}),
      ...partition,
      ...(typeof rec.expires === 'number' && Number.isFinite(rec.expires) && rec.expires > 0
        ? { expires: Math.floor(rec.expires) }
        : {}),
    })
  }
  return out
}

declare const custodyHeaderMapBrand: unique symbol

/**
 * A persona-custody header map whose every name is an RFC 9110 `token` and whose every value is free of CR / LF / NUL
 * (RFC 9110 §5.5). Minted only by {@link sanitizeHeaders} (drops invalid entries) and {@link custodyHeaderMap} (fails
 * closed), so a raw operator / wire bag can never be returned from a custody codec as if it were validated.
 */
export type CustodyHeaderMap = Readonly<Record<string, string>> & {
  readonly [custodyHeaderMapBrand]: true
}

/** Mint a {@link CustodyHeaderMap}; throws (naming the header, never its value) on any name or value off the grammar. */
export function custodyHeaderMap(headers: Readonly<Record<string, unknown>>): CustodyHeaderMap {
  for (const [name, value] of Object.entries(headers)) {
    if (!isHttpToken(name))
      throw new TypeError(`Header name ${JSON.stringify(name.slice(0, 64))} is not an HTTP token.`)
    if (typeof value !== 'string') throw new TypeError(`Header "${name}" must have a string value.`)
    if (hasFieldValueCtl(value))
      throw new TypeError(`Header "${name}" has a value containing CR, LF or NUL.`)
  }
  return { ...headers } as CustodyHeaderMap
}

export function sanitizeHeaders(input: unknown): CustodyHeaderMap {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return custodyHeaderMap({})
  const out = new Map<string, string>()
  for (const [rawName, rawValue] of Object.entries(input as Record<string, unknown>)) {
    const name = rawName.trim()
    if (!isHttpToken(name)) {
      reportRejectedEntry('header', name, 'invalid_name')
    } else if (Object.hasOwn(UNSAFE_BUNDLE_HEADERS, name.toLowerCase())) {
      reportRejectedEntry('header', name, 'connection_header')
    } else if (typeof rawValue !== 'string' || hasFieldValueCtl(rawValue)) {
      reportRejectedEntry('header', name, 'invalid_value')
    } else {
      out.set(name, rawValue)
    }
  }
  return custodyHeaderMap(Object.fromEntries(out))
}

function sanitizeStorageSnapshot(
  input: unknown,
  origin: CanonicalOrigin,
): PersonaStorageSnapshot | null {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return null
  const pick = (raw: unknown): Record<string, string> | undefined => {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined
    const out = new Map<string, string>()
    for (const [key, value] of Object.entries(raw as Record<string, unknown>)) {
      if (key && typeof value === 'string') out.set(key, value)
    }
    return out.size ? Object.fromEntries(out) : undefined
  }
  const localStorage = pick((input as PersonaStorageSnapshot).localStorage)
  const sessionStorage = pick((input as PersonaStorageSnapshot).sessionStorage)
  const indexedDB = normalizeOriginIndexedDb((input as PersonaStorageSnapshot).indexedDB, origin)
  if (!localStorage && !sessionStorage && !indexedDB.length) return null
  return {
    ...(localStorage ? { localStorage } : {}),
    ...(sessionStorage ? { sessionStorage } : {}),
    ...(indexedDB.length ? { indexedDB } : {}),
  }
}

function sanitizeOriginPattern(raw: unknown): string | null {
  if (typeof raw !== 'string' || !raw.trim()) return null
  try {
    const url = new URL(raw.trim())
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null
    if (url.username || url.password) return null
    if (url.hostname === '*') return null
    if (url.hostname.includes('*') && !url.hostname.startsWith('*.')) return null
    return url.origin
  } catch {
    return null
  }
}

/** Throws when rules were given but none is readable: a bundle without rules is sent to every allowlisted origin. */
function sanitizeAttachments(input: unknown): PersonaOriginAttachment[] {
  if (input === undefined || input === null) return []
  if (!Array.isArray(input)) throw new Error('Persona session origin rules are not a list.')
  const out: PersonaOriginAttachment[] = []
  const seen = new Set<string>()
  for (const entry of input) {
    if (!entry || typeof entry !== 'object') continue
    const rec = entry as Partial<PersonaOriginAttachment>
    const origin = sanitizeOriginPattern(rec.origin)
    if (!origin || seen.has(origin)) continue
    seen.add(origin)
    // A declared limit stays one: without a usable name it admits no cookie.
    const named: unknown[] = Array.isArray(rec.cookies) ? rec.cookies : []
    const cookies = named.filter(
      (name): name is string => typeof name === 'string' && isCustodyCookieName(name),
    )
    const headers = sanitizeHeaders(rec.headers)
    out.push({
      origin,
      ...(rec.cookies === undefined ? {} : { cookies: [...new Set(cookies)] }),
      ...(Object.keys(headers).length ? { headers } : {}),
      ...(rec.storage === 'local' ||
      rec.storage === 'session' ||
      rec.storage === 'both' ||
      rec.storage === false
        ? { storage: rec.storage }
        : {}),
    })
  }
  if (input.length > 0 && out.length === 0)
    throw new Error('Persona session origin rules name no readable origin.')
  return out
}

function sanitizeStorageByOrigin(input: unknown): Record<string, PersonaStorageSnapshot> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return {}
  const out = new Map<CanonicalOrigin, PersonaStorageSnapshot>()
  for (const [rawOrigin, rawSnapshot] of Object.entries(input as Record<string, unknown>)) {
    const origin = canonicalOrigin(rawOrigin)
    if (!origin) continue
    const snapshot = sanitizeStorageSnapshot(rawSnapshot, origin)
    if (!snapshot) continue
    out.set(origin, snapshot)
  }
  return Object.fromEntries(out)
}

export function sanitizeHeadersByOrigin(input: unknown): Record<string, Record<string, string>> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return {}
  const out = new Map<string, CustodyHeaderMap>()
  for (const [rawOrigin, rawHeaders] of Object.entries(input as Record<string, unknown>)) {
    const origin = sanitizeOriginPattern(rawOrigin)
    if (!origin) continue
    const headers = sanitizeHeaders(rawHeaders)
    if (!Object.keys(headers).length) continue
    out.set(origin, headers)
  }
  return Object.fromEntries(out)
}

function mergeHeadersCaseInsensitive(base: HeaderBag, override: HeaderBag): Map<string, string> {
  const out = new Map<string, string>()
  const apply = (src: HeaderBag) => {
    if (!src) return
    for (const [k, v] of Object.entries(src)) {
      const lower = k.toLowerCase()
      for (const existing of out.keys()) {
        if (existing.toLowerCase() === lower) out.delete(existing)
      }
      out.set(k, v)
    }
  }
  apply(base)
  apply(override)
  return out
}

/**
 * Normalize an untrusted bundle (operator import, persisted file, adapter output). Throws when the normalized bundle is
 * over the snapshot budget.
 */
export function normalizePersonaBundle(input: unknown): PersonaCredentialBundle | undefined {
  const bundle = sanitizePersonaBundle(input)
  return bundle && admitSessionSnapshot('persona_bundle', bundle)
}

function sanitizePersonaBundle(input: unknown): PersonaCredentialBundle | undefined {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return undefined
  const rec = input as PersonaCredentialBundle
  const cookies = sanitizeCookieRecords(rec.cookies)
  const headers = sanitizeHeaders(rec.headers)
  const attachments = sanitizeAttachments(rec.attachments)
  const storageByOrigin = sanitizeStorageByOrigin(rec.storageByOrigin)
  const hasStorageByOrigin = Object.keys(storageByOrigin).length > 0
  if (!cookies.length && !Object.keys(headers).length && !attachments.length && !hasStorageByOrigin)
    return undefined
  return {
    v: 2,
    ...(cookies.length ? { cookies } : {}),
    ...(Object.keys(headers).length ? { headers } : {}),
    ...(attachments.length ? { attachments } : {}),
    ...(hasStorageByOrigin ? { storageByOrigin } : {}),
  }
}

/** True when a parsed request origin matches an exact or `*.` subdomain-glob attachment rule. */
export function originMatchesAttachment(target: URL, pattern: string): boolean {
  let rule: URL
  try {
    rule = new URL(pattern)
  } catch {
    return false
  }
  if (target.protocol !== rule.protocol) return false
  if (target.port !== rule.port) return false
  const host = target.hostname.toLowerCase()
  const ruleHost = rule.hostname.toLowerCase()
  if (!ruleHost.includes('*')) return host === ruleHost
  const suffix = ruleHost.slice(2) // strip `*.`
  return host === suffix || host.endsWith(`.${suffix}`)
}

/**
 * RFC 6265 §5.1.4 default-path: the request path's directory (everything before its right-most `/`), or `/` when
 * the request path is empty, not absolute, or has no directory beyond the root.
 */
export function defaultCookiePath(requestPath: string): string {
  if (!requestPath.startsWith('/')) return '/'
  const lastSlash = requestPath.lastIndexOf('/')
  return lastSlash <= 0 ? '/' : requestPath.slice(0, lastSlash)
}

/**
 * RFC 6265 §5.4 step 2: longer (more specific) cookie paths first; stable for equal lengths. A rotated
 * path-scoped cookie therefore always precedes a stale same-name root cookie in the `Cookie` header.
 */
export function orderCookiesByPathSpecificity<T extends { path: string }>(
  cookies: readonly T[],
): T[] {
  return cookies
    .map((cookie, index) => ({ cookie, index }))
    .sort((a, b) => b.cookie.path.length - a.cookie.path.length || a.index - b.index)
    .map(entry => entry.cookie)
}

/** Whether a user agent attaches `cookie` to some path of `origin` (host scope, `Secure`, expiry). */
export function cookieAppliesToOrigin(cookie: PersonaCookieRecord, origin: URL): boolean {
  if (!recordedCookieAdmitsHost(cookie.domain, origin.hostname)) return false
  if (cookie.secure === true && !isTrustworthyCookieOrigin(origin)) return false
  if (typeof cookie.expires === 'number' && cookie.expires > 0 && cookie.expires < Date.now())
    return false
  return true
}

function matchingAttachment(
  bundle: PersonaCredentialBundle,
  origin: URL,
): PersonaOriginAttachment | null {
  const attachments = bundle.attachments ?? []
  if (!attachments.length) return null
  let best: PersonaOriginAttachment | null = null
  let bestScore = -1
  for (const attachment of attachments) {
    if (!originMatchesAttachment(origin, attachment.origin)) continue
    // Exact origin beats a glob; more specific globs beat broader ones.
    const score = attachment.origin.includes('*') ? attachment.origin.length : 10_000
    if (score > bestScore) {
      best = attachment
      bestScore = score
    }
  }
  return best
}

/**
 * Build the credentialed frame (headers + scoped cookies + storage) for one origin.
 *
 * When a bundle is present, cookie attachment honours cookie domain/secure/expiry rules and
 * the per-origin attachment allowlist. Legacy single-value sessions (cookie header string or
 * bearer token) are preserved exactly as before so existing broker call sites keep working.
 */
export function frameForSessionOrigin(
  session: MintedPersonaSession | null | undefined,
  originAllowlist: readonly string[],
  origin: CanonicalOrigin,
  legacyHeaderName?: string | null,
): PersonaCredentialFrame | null {
  if (!session || !originAllowlist.includes(origin)) return null
  let parsedOrigin: URL
  try {
    parsedOrigin = new URL(origin)
  } catch {
    return null
  }
  // Runs for every request; the snapshot budget was enforced when custody read or wrote the session.
  const bundle = session.bundle ? sanitizePersonaBundle(session.bundle) : undefined
  if (!bundle) {
    if (!session.value) return null
    if (session.headerType === 'bearer')
      return { headers: { Authorization: 'Bearer ' + session.value }, cookies: [], storage: null }
    if (session.headerType === 'cookie')
      return { headers: { Cookie: session.value }, cookies: [], storage: null }
    return {
      headers: { [session.headerName || legacyHeaderName || 'X-Api-Key']: session.value },
      cookies: [],
      storage: null,
    }
  }

  const attachment = matchingAttachment(bundle, parsedOrigin)
  const attachmentsDeclared = Boolean(bundle.attachments?.length)
  if (attachmentsDeclared && !attachment) {
    // A mapped bundle never covers an unmapped sibling origin, whether its rules are exact or globs.
    return null
  }

  const allowedCookieNames = attachment?.cookies ? new Set(attachment.cookies) : null
  // The frame serves every request path on `origin`, so path scope is ordered (never dropped) here.
  const cookies = orderCookiesByPathSpecificity(
    (bundle.cookies ?? []).filter(cookie => {
      if (allowedCookieNames && !allowedCookieNames.has(cookie.name)) return false
      return cookieAppliesToOrigin(cookie, parsedOrigin)
    }),
  )

  const headers = mergeHeadersCaseInsensitive(bundle.headers, attachment?.headers)
  if (cookies.length) {
    for (const existing of headers.keys()) {
      if (existing.toLowerCase() === 'cookie') headers.delete(existing)
    }
    headers.set('Cookie', cookies.map(cookie => `${cookie.name}=${cookie.value}`).join('; '))
  }

  const held = bundle.storageByOrigin?.[parsedOrigin.origin]
  const mode = attachment?.storage ?? 'both'
  const kept: PersonaStorageSnapshot = {
    ...(mode !== 'session' && held?.localStorage ? { localStorage: { ...held.localStorage } } : {}),
    ...(mode !== 'local' && held?.sessionStorage
      ? { sessionStorage: { ...held.sessionStorage } }
      : {}),
    ...(mode !== 'session' && held?.indexedDB ? { indexedDB: held.indexedDB } : {}),
  }
  const storage = mode !== false && Object.keys(kept).length > 0 ? kept : null

  // A storage-only session still needs a frame (a page hydrates from it), but no HTTP attachment.
  if (!headers.size && !cookies.length && !storage) return null
  return { headers: Object.fromEntries(headers), cookies, storage }
}
