/**
 * Request-broker cookie codec helpers (pure): Set-Cookie header -> jar entries, `Cookie` header pairs, RFC-6265 default
 * cookie paths, and the Vault-vs-jar cookie precedence rule. Split out of `broker-jar.ts`, which re-exports them.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { ResolvedPersona } from '../custody/vault.ts'
import { cookieCodec } from '../auth/auth-credential-codec.ts'
import type { BrowserMirrorCookie, JarCookieEntry } from './broker-jar-types.ts'
import { isTrustworthyCookieOrigin } from '../custody/vault-bundle.ts'
import { cookieHeaderPairs, jarCookieRidesToOrigin } from './broker-hop-cookies.ts'
import { recordedCookieDomain, storedCookieHostAdmits } from '../../core/http/cookie-scope.ts'

export function normalizeCookiePath(rawPath: string | undefined, requestPathname: string): string {
  if (rawPath && rawPath.startsWith('/')) {
    return rawPath.length > 1 && rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath
  }
  const idx = requestPathname.lastIndexOf('/')
  if (idx <= 0) return '/'
  return requestPathname.slice(0, idx)
}

export function parseSetCookieHeaderEntries(
  headers: IncomingHttpHeaders,
  requestUrl: URL,
): Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> {
  const raw = headers['set-cookie']
  if (!raw) return []
  const out: Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> = []
  const now = Date.now()
  for (const line of Array.isArray(raw) ? raw : [raw]) {
    const parsed = cookieCodec.parseSetCookie(line, requestUrl, now)
    if (!parsed) continue
    const { name, value, hostOnly, domain, secure, httpOnly, expiresAt } = parsed
    const path = normalizeCookiePath(parsed.path, requestUrl.pathname)
    // Host-only keys stay scoped to the issuing origin (port included); Domain keys are
    // shared across in-scope subdomains (`app.` <-> `api.`) inside the same session jar.
    const scopeKey = hostOnly ? `host:${requestUrl.origin}` : `domain:${domain}`
    out.push({
      action: parsed.expired ? 'delete' : 'set',
      entry: {
        key: `${scopeKey}\0${path}\0${name}`,
        origin: requestUrl.origin,
        domain,
        hostOnly,
        name,
        value,
        path,
        secure,
        httpOnly,
        sameSite: parsed.sameSite ?? null,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
        setAt: now,
        rotatedFromResponse: true,
        writeCount: 0,
      },
    })
  }
  return out
}

/** `Cookie` header pairs, first-wins on a repeated name (RFC 6265 §5.4: the most specific path is sent first). */
export function parseCookieHeaderPairs(headerValue: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const [name, value] of cookieHeaderPairs(headerValue))
    if (!out.has(name)) out.set(name, value)
  return out
}

export function personaVaultUpdatedAtMs(persona: ResolvedPersona | undefined): number {
  if (!persona) return 0
  return Math.max(
    persona.session?.updatedAt ?? 0,
    persona.sessionMtimeMs ?? 0,
    persona.secretMtimeMs ?? 0,
  )
}

export function jarCookieSupersedesVault(
  entry: JarCookieEntry,
  vaultValue: string,
  vaultUpdatedAtMs: number,
  jarVaultRefreshedAtMs: number,
): boolean {
  if (!entry.rotatedFromResponse) return false
  if (entry.value === vaultValue) return false
  if (entry.vaultValueAtWrite !== vaultValue) return false
  if (jarVaultRefreshedAtMs > 0 && entry.setAt < jarVaultRefreshedAtMs) return false
  if (vaultUpdatedAtMs > 0 && Math.floor(vaultUpdatedAtMs) > entry.setAt) return false
  return true
}

/** Browser-safe projection of the live, non-HttpOnly jar cookies riding to `parsed` (mirrored into Playwright). */
export function browserMirrorCookiesOf(
  cookies: Iterable<JarCookieEntry>,
  parsed: URL,
): BrowserMirrorCookie[] {
  const now = Date.now()
  const out: BrowserMirrorCookie[] = []
  for (const entry of cookies) {
    if (entry.httpOnly) continue
    if (!storedCookieHostAdmits(entry, parsed)) continue
    if (entry.expiresAt !== undefined && entry.expiresAt <= now) continue
    if (!jarCookieRidesToOrigin(entry, parsed)) continue
    const sameSite = entry.sameSite?.toLowerCase()
    out.push({
      name: entry.name,
      value: entry.value,
      domain: entry.hostOnly ? parsed.hostname : recordedCookieDomain(entry.domain, false),
      path: entry.path,
      // A lab origin's `Secure` cookie rides plain HTTP: the page only observes it without the attribute.
      secure: entry.secure && isTrustworthyCookieOrigin(parsed),
      httpOnly: false,
      sameSite: sameSite === 'strict' ? 'Strict' : sameSite === 'none' ? 'None' : 'Lax',
      ...(entry.expiresAt !== undefined ? { expires: Math.floor(entry.expiresAt / 1000) } : {}),
    })
  }
  return out
}
