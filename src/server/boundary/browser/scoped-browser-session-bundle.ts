/**
 * Persona session-bundle normalization for {@link ScopedBrowser} contexts (split verbatim from `scoped-browser.ts`):
 * structural reads of caller/vault session material (cookies, web storage, init script, headers). Any present
 * material forms a bundle (headers-only included). Oversized or header-injecting bundles are rejected WHOLE
 * (`SessionBundleRejectedError`, thrown before any context is seeded) — credential values are never sliced.
 */
import type { Grant } from '../transport/broker.ts'
import { cookieRecordsFromHeader } from '../auth/persona-auth.ts'
import { buildPersonaBrowserAttachment } from '../custody/vault.ts'
import {
  CREDENTIAL_PROVENANCE_BUDGET,
  PERSONA_TOKEN_DISCOVERY_BUDGET,
} from '../../core/budgets/run-safety-budgets-auth.ts'
import { alignSeedCookieDomain } from './session-seed.ts'
import type { BrowserSeedCookie } from './scoped-browser.ts'
import type { BrowserSessionBundle } from './scoped-browser-types.ts'

/**
 * Untrusted session-bundle ceilings. No dedicated session-bundle budget is registered, so the nearest registered
 * credential ceilings bound it: raw entries (cookies + storage + headers) share the credential JSON node walk
 * (`PERSONA_TOKEN_DISCOVERY_BUDGET.maxNodes`); retained credential chars share the captured login-body ceiling
 * (`CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars`).
 */
const SESSION_BUNDLE_CEILINGS = Object.freeze({
  maxEntries: PERSONA_TOKEN_DISCOVERY_BUDGET.maxNodes,
  maxEntriesBudget: 'PERSONA_TOKEN_DISCOVERY_BUDGET.maxNodes',
  maxChars: CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars,
  maxCharsBudget: 'CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars',
})

type SessionBundleRejectReason =
  | 'entry_budget_exceeded'
  | 'char_budget_exceeded'
  | 'header_control_chars'

/** Whole-bundle rejection: nothing from the bundle is applied. The message names counts and budgets, never values. */
class SessionBundleRejectedError extends Error {
  readonly reason: SessionBundleRejectReason
  constructor(reason: SessionBundleRejectReason, detail: string) {
    super(`Session bundle rejected (${reason}): ${detail}; no session material was applied.`)
    this.name = 'SessionBundleRejectedError'
    this.reason = reason
  }
}

function overBudget(
  reason: SessionBundleRejectReason,
  observed: number,
  ceiling: number,
  budget: string,
) {
  return new SessionBundleRejectedError(reason, `${observed} exceeds ${budget}=${ceiling}`)
}

const HEADER_CONTROL_CHARS = /[\r\n\0]/

function plainRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null
}

function rawEntryCount(record: Record<string, unknown>): number {
  let entries = Array.isArray(record.cookies) ? record.cookies.length : 0
  for (const key of ['localStorage', 'sessionStorage', 'headers']) {
    const nested = plainRecord(record[key])
    if (nested) entries += Object.keys(nested).length
  }
  return entries
}

/**
 * Normalize untrusted session material into a {@link BrowserSessionBundle} (`null` when no usable material).
 * Throws `SessionBundleRejectedError` when the bundle exceeds a registered ceiling or carries a header with
 * CR/LF/NUL; callers must surface the rejection (never fall back to an unseeded or partially seeded context).
 */
export function normalizeSeedBundle(raw: unknown): BrowserSessionBundle | null {
  const record = plainRecord(raw)
  if (!record) return null
  const entries = rawEntryCount(record)
  const ceilings = SESSION_BUNDLE_CEILINGS
  if (entries > ceilings.maxEntries) {
    throw overBudget(
      'entry_budget_exceeded',
      entries,
      ceilings.maxEntries,
      ceilings.maxEntriesBudget,
    )
  }
  let chars = 0
  const bundle: BrowserSessionBundle = {}
  if (Array.isArray(record.cookies)) {
    const cookies: BrowserSeedCookie[] = []
    for (const candidate of record.cookies) {
      const c = plainRecord(candidate)
      if (
        !c ||
        typeof c.name !== 'string' ||
        typeof c.value !== 'string' ||
        typeof c.domain !== 'string'
      )
        continue
      const path = typeof c.path === 'string' && c.path ? c.path : '/'
      chars += c.name.length + c.value.length + c.domain.length + path.length
      const expiresRaw =
        typeof c.expires === 'number' && Number.isFinite(c.expires) ? c.expires : undefined
      const sameSiteRaw = typeof c.sameSite === 'string' ? c.sameSite : undefined
      cookies.push({
        name: c.name,
        value: c.value,
        domain: c.domain,
        path,
        secure: c.secure === true,
        httpOnly: c.httpOnly === true,
        ...(sameSiteRaw === 'Strict' || sameSiteRaw === 'Lax' || sameSiteRaw === 'None'
          ? { sameSite: sameSiteRaw }
          : {}),
        // Playwright expects epoch seconds; accept millisecond timestamps defensively.
        ...(expiresRaw !== undefined
          ? { expires: Math.floor(expiresRaw > 1e12 ? expiresRaw / 1000 : expiresRaw) }
          : {}),
      })
    }
    if (cookies.length > 0) bundle.cookies = cookies
  }
  const normalizeStorage = (value: unknown): Record<string, string> | undefined => {
    const source = plainRecord(value)
    if (!source) return undefined
    const out: Record<string, string> = {}
    for (const [k, v] of Object.entries(source)) {
      if (!k || typeof v !== 'string') continue
      chars += k.length + v.length
      out[k] = v
    }
    return Object.keys(out).length > 0 ? out : undefined
  }
  const local = normalizeStorage(record.localStorage)
  const session = normalizeStorage(record.sessionStorage)
  if (local) bundle.localStorage = local
  if (session) bundle.sessionStorage = session
  if (typeof record.initScript === 'string' && record.initScript)
    bundle.initScript = record.initScript
  const rawHeaders = plainRecord(record.headers)
  if (rawHeaders) {
    const headers: Record<string, string> = {}
    for (const [k, v] of Object.entries(rawHeaders)) {
      if (typeof v !== 'string') continue
      if (HEADER_CONTROL_CHARS.test(k + v)) {
        throw new SessionBundleRejectedError(
          'header_control_chars',
          'a header name/value carries CR, LF or NUL',
        )
      }
      chars += k.length + v.length
      headers[k] = v
    }
    if (Object.keys(headers).length > 0) bundle.headers = headers
  }
  if (chars > ceilings.maxChars) {
    throw overBudget('char_budget_exceeded', chars, ceilings.maxChars, ceilings.maxCharsBudget)
  }
  return Object.keys(bundle).length > 0 ? bundle : null
}
/** Structural read of optional persona session material (legacy `headerType`/`value` sessions keep working). */
export function personaSessionBundle(
  grant: Grant,
  persona: string | undefined,
  origin?: string,
): BrowserSessionBundle | null {
  if (!persona) return null
  const resolved = grant.personas?.get(persona)
  if (!resolved) return null
  if (origin) {
    try {
      const attachment = buildPersonaBrowserAttachment(resolved, origin)
      if (attachment) {
        const cookies = attachment.cookies.map(cookie => ({
          name: cookie.name,
          value: cookie.value,
          domain: alignSeedCookieDomain(cookie, origin).domain,
          path: cookie.path,
          secure: cookie.secure,
          httpOnly: cookie.httpOnly,
          ...(cookie.sameSite ? { sameSite: cookie.sameSite } : {}),
          ...(cookie.expires !== undefined ? { expires: cookie.expires } : {}),
        }))
        const headers: Record<string, string> = { ...attachment.headers }
        // A cookie-auth persona stores a raw Cookie header. A pooled context must own the jar
        // instead: split the header into individual HttpOnly cookies and never forward it.
        const rawCookieHeader = headers.Cookie ?? headers.cookie
        if (rawCookieHeader) {
          if (cookies.length === 0) {
            for (const record of cookieRecordsFromHeader(rawCookieHeader, origin)) {
              cookies.push({
                name: record.name,
                value: record.value,
                domain: record.domain,
                path: record.path,
                secure: record.secure === true,
                httpOnly: record.httpOnly === true,
                ...(record.sameSite ? { sameSite: record.sameSite } : {}),
                ...(record.expires !== undefined ? { expires: record.expires } : {}),
              })
            }
          }
          delete headers.Cookie
          delete headers.cookie
        }
        return {
          ...(cookies.length > 0 ? { cookies } : {}),
          ...(attachment.storage?.localStorage
            ? { localStorage: attachment.storage.localStorage }
            : {}),
          ...(attachment.storage?.sessionStorage
            ? { sessionStorage: attachment.storage.sessionStorage }
            : {}),
          ...(attachment.initScript ? { initScript: attachment.initScript } : {}),
          ...(Object.keys(headers).length > 0 ? { headers } : {}),
        }
      }
    } catch {
      // Fall through to structural legacy material.
    }
  }
  const record = resolved as unknown as Record<string, unknown>
  for (const key of ['sessionBundle', 'bundle']) {
    const bundle = normalizeSeedBundle(record[key])
    if (bundle) return bundle
  }
  return normalizeSeedBundle({
    cookies: record.cookies,
    localStorage: record.localStorage,
    sessionStorage: record.sessionStorage,
  })
}
