/**
 * THE cookie scope primitive (RFC 6265 §5.1.3 domain-match, §5.1.4 path-match). Every custody reader that asks
 * "does this cookie (or this clear) reach that request?" answers it here, so persona bundles, the broker jar and
 * session-death attribution cannot drift apart again (request origin scope is `normalizeScopeOrigin` in
 * `core/scope/policy.ts`):
 *
 * - a cookie `Domain` is canonical before it is compared (`Domain=.App.Example.` and `app.example` are one scope: a
 *   leading dot is ignored, RFC 6265 §5.2.3), and IP literals domain-match only exactly;
 * - a cookie (or a `Set-Cookie` clear) reaches a request only when BOTH its domain and its path match: a clear at
 *   `Path=/admin` never touches the cookie a `/app` request carried.
 */
import { isIpLiteralHost, normalizeHostname } from '../../public-suffix.ts'
import { stripBracketsAndZone } from '../ports/floor-and-load.ts'

/** Canonical cookie scope domain: leading dots dropped, host-normalized (lower-case, ASCII, no trailing dot). */
export function canonicalCookieDomain(domain: string): string {
  return normalizeHostname(domain.replace(/^\.+/, ''))
}

/** RFC 6265 §5.1.3 domain-match of `host` against a cookie `domain` (canonicalized; IP literals match only exactly). */
export function cookieDomainMatchesHost(domain: string, host: string): boolean {
  const cookieDomain = canonicalCookieDomain(domain)
  const requestHost = normalizeHostname(host)
  if (!cookieDomain || !requestHost) return false
  if (requestHost === cookieDomain) return true
  return (
    !isIpLiteralHost(requestHost) &&
    !isIpLiteralHost(cookieDomain) &&
    requestHost.endsWith(`.${cookieDomain}`)
  )
}

/**
 * The `domain` spelling of a recorded cookie (Playwright's): `.example.com` for a cookie issued with a `Domain`
 * attribute, the bare host for a host-only one. An IP literal has no subdomains, so it is always host-only.
 */
export function recordedCookieDomain(domain: string, hostOnly: boolean): string {
  return hostOnly || isIpLiteralHost(domain) ? domain : `.${domain}`
}

/**
 * The jar-slot spelling of a recorded cookie `domain` (RFC 6265 §5.3 step 11 identity): `.example.com` for a `Domain`
 * cookie, the bare host for a host-only one, so the two never collide. Browsers store an IP literal or single-label
 * (`localhost`) `Domain` as host-only, so those share the host's slot.
 */
export function cookieSlotDomain(domain: string): string {
  const bare = stripBracketsAndZone(canonicalCookieDomain(domain))
  const shared = domain.trim().startsWith('.') && bare.includes('.') && !isIpLiteralHost(bare)
  return shared ? `.${bare}` : bare
}

/** Whether a recorded cookie `domain` ({@link recordedCookieDomain}) admits `host`: a dotless one is host-only. */
export function recordedCookieAdmitsHost(domain: string, host: string): boolean {
  if (domain.startsWith('.')) return cookieDomainMatchesHost(domain, host)
  const bare = (raw: string) => stripBracketsAndZone(normalizeHostname(raw))
  const cookieHost = bare(domain)
  return cookieHost !== '' && cookieHost === bare(host)
}

/** RFC 6265 §5.1.4 path-match of a request path against a cookie path. */
export function cookiePathMatches(requestPath: string, cookiePath: string): boolean {
  if (cookiePath === '/') return true
  if (requestPath === cookiePath) return true
  const prefix = cookiePath.endsWith('/') ? cookiePath : `${cookiePath}/`
  return requestPath.startsWith(prefix)
}

/**
 * Host scope of a stored (jar) cookie: a host-only cookie rides only to its exact issuing origin (port included); a
 * `Domain` cookie domain-matches.
 */
export interface StoredCookieHostScope {
  readonly hostOnly: boolean
  readonly origin: string
  readonly domain: string
}

/** Whether a stored cookie's host scope admits `url` (see {@link StoredCookieHostScope}). */
export function storedCookieHostAdmits(scope: StoredCookieHostScope, url: URL): boolean {
  return scope.hostOnly
    ? scope.origin === url.origin
    : cookieDomainMatchesHost(scope.domain, url.hostname)
}

/**
 * Whether a cookie slot `(domain, path)` reaches `url`: domain-match AND path-match. A `Set-Cookie` clear of a slot
 * that does not reach the request cannot be a clear of the cookie that request carried.
 */
export function cookieSlotReaches(
  slot: { readonly domain: string; readonly path: string },
  url: URL,
): boolean {
  return (
    cookieDomainMatchesHost(slot.domain, url.hostname) && cookiePathMatches(url.pathname, slot.path)
  )
}
