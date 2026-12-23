/**
 * Wire-attested session end: the ONE grammar the host reads "this route ends a session" from. It replaces the deleted
 * `logout` / `signout` URL wordlist: a route is a session end only because the wire said so, never because of how
 * its path is spelled (a `/api/catalog/logoff-codes` read stays a read; a non-English `/abmelden` that deletes the
 * session cookie is a session end).
 *
 * Wire attestations (pure, synchronous, zero I/O):
 * - an RFC 6265 §5.3 deletion (`Max-Age<=0`, past `Expires`, empty value) of an auth-lifecycle cookie the request
 *   carried: judged by the shared cookie codec at the boundary, passed in as `authCookieDeleted`;
 * - W3C Clear Site Data §3.1 `Clear-Site-Data: "cookies"` or `"*"` (each type a quoted string, matched exactly);
 * - authorization-server metadata (OIDC Discovery 1.0 §3 / RFC 8414 §2, identified by its required `issuer`)
 *   advertising an OIDC RP-Initiated Logout 1.0 `end_session_endpoint` (§2.1: `GET` and `POST`) or an RFC 7009
 *   `revocation_endpoint` (§2.1: `POST`).
 */
import type { AuthCustodyRoute } from './auth-custody-facts.ts'
import { headerCI, type HeaderBag } from './header-read.ts'
import { canonicalMethod } from './method-semantics.ts'
import { creditReading, parseWireJsonText } from '../json/wire-json.ts'

/** Clear Site Data types that clear the session's cookies (`"*"` clears every type). */
export type ClearSiteDataCookieDirective = 'cookies' | '*'

/** How one response attested a session end (`null` from {@link sessionEndWireOf} = no attestation). */
export type SessionEndWire =
  | { readonly kind: 'auth_cookie_deleted' }
  | { readonly kind: 'clear_site_data'; readonly directive: ClearSiteDataCookieDirective }

const AUTH_COOKIE_DELETED: SessionEndWire = Object.freeze({ kind: 'auth_cookie_deleted' })

/** The cookie-clearing type of a `Clear-Site-Data` response header, or `null` when it clears no cookies. */
export function clearSiteDataCookieDirective(
  headers: HeaderBag,
): ClearSiteDataCookieDirective | null {
  const raw = headerCI(headers, 'clear-site-data')
  let directive: ClearSiteDataCookieDirective | null = null
  for (const member of raw.split(',')) {
    const quoted = member.trim()
    if (quoted.length < 2 || !quoted.startsWith('"') || !quoted.endsWith('"')) continue
    const type = quoted.slice(1, -1)
    if (type === '*') return '*'
    if (type === 'cookies') directive = 'cookies'
  }
  return directive
}

/**
 * The response's session-end attestation: a `Clear-Site-Data` cookie clear, else the boundary codec's verdict that
 * it deleted an auth-lifecycle cookie the request carried (`authCookieDeleted`).
 */
export function sessionEndWireOf(
  headers: HeaderBag,
  authCookieDeleted: boolean,
): SessionEndWire | null {
  const directive = clearSiteDataCookieDirective(headers)
  if (directive !== null) return { kind: 'clear_site_data', directive }
  return authCookieDeleted ? AUTH_COOKIE_DELETED : null
}

/** The bare `(origin, method, path)` route of a request (never its query or fragment). */
export function sessionEndRouteOf(url: URL, method: string): AuthCustodyRoute {
  return { origin: url.origin, method: canonicalMethod(method), path: url.pathname }
}

const httpEndpoint = (value: unknown): URL | null => {
  const url = typeof value === 'string' ? URL.parse(value) : null
  return url !== null && (url.protocol === 'https:' || url.protocol === 'http:') ? url : null
}

/**
 * Session-end routes an authorization-server metadata document advertises: `end_session_endpoint` (`GET` + `POST`)
 * and `revocation_endpoint` (`POST`). A body that is not one unambiguous JSON object with an absolute HTTP(S)
 * `issuer` advertises nothing.
 */
export function advertisedSessionEndRoutes(body: string): AuthCustodyRoute[] {
  const reading = creditReading(parseWireJsonText(body))?.value
  if (typeof reading !== 'object' || reading === null || Array.isArray(reading)) return []
  const metadata = reading as Readonly<Record<string, unknown>>
  if (httpEndpoint(metadata['issuer']) === null) return []
  const routes: AuthCustodyRoute[] = []
  const endSession = httpEndpoint(metadata['end_session_endpoint'])
  if (endSession)
    routes.push(sessionEndRouteOf(endSession, 'GET'), sessionEndRouteOf(endSession, 'POST'))
  const revocation = httpEndpoint(metadata['revocation_endpoint'])
  if (revocation) routes.push(sessionEndRouteOf(revocation, 'POST'))
  return routes
}

/** Same `(origin, method, path)` (a `HEAD` reaches the route a `GET` does: RFC 9110 §9.3.2). */
export function sameSessionRoute(route: AuthCustodyRoute, other: AuthCustodyRoute): boolean {
  if (route.origin !== other.origin || route.path !== other.path) return false
  const method = (m: string) => (canonicalMethod(m) === 'HEAD' ? 'GET' : canonicalMethod(m))
  return method(route.method) === method(other.method)
}

/** Whether a request `route` hits one of the wire-attested `sessionEndRoutes`. */
export function hitsSessionEndRoute(
  sessionEndRoutes: readonly AuthCustodyRoute[],
  route: AuthCustodyRoute,
): boolean {
  return sessionEndRoutes.some(known => sameSessionRoute(known, route))
}
