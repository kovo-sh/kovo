/**
 * Custody-attested auth-sink classifier (pure, zero I/O): reads an auth-redirect target (3xx `Location`, Next
 * `x-action-redirect`, bare Flight navigation-directive row) against what the host itself proved about authentication,
 * never against path vocabulary:
 *
 * - RFC 6749 / OIDC authorization requests and SAML 2.0 messages by wire grammar ({@link matchAuthWireSink}), any origin;
 * - the run's observed login custody: `GET` credential minters (`verifiedLoginTargets`) and login form entry pages
 *   (`loginEntryRoutes`) on their exact origin + path;
 * - an attested IdP origin (`idpOrigins`) reached cross-origin from the operation's own origin (an app that is its own
 *   IdP never turns every same-origin hop into an auth sink);
 * - the anonymous-control `Location` differential: the credentialless control of the same operation was redirected to
 *   exactly this target while the persona baseline was served (2xx) instead.
 *
 * Fail-closed: an unparseable / non-http(s) target, a non-canonical operation origin, or a missing witness attests
 * nothing (`null`), so custody only ever widens the canonical positional floor with host-proven sinks.
 */
import { type AuthCustodyRoute, matchAuthWireSink } from './auth-custody-facts.ts'

/** One recorded exchange's redirect facts: its HTTP status and `Location` header (`''` when absent). */
export interface RedirectObservation {
  readonly status: number
  readonly location: string
}

/** The anonymous-control differential of one operation: its credentialless control vs. the persona baseline. */
export interface AnonControlRedirect {
  readonly anon: RedirectObservation
  readonly baseline: RedirectObservation
}

/** Host-custodied auth-sink facts bound to one operation (its origin) and the run's observed login custody. */
export interface AuthSinkCustody {
  /** Canonical `scheme://host[:port]` origin of the operation whose response is being classified. */
  readonly requestOrigin: string
  /** Endpoints whose responses minted a credential the app then sent (`ObservedAuthCustodyFacts`). */
  readonly verifiedLoginTargets: readonly AuthCustodyRoute[]
  /** Login form entry pages of the persona login captures (`ObservedCustodyManifest.loginEntryRoutes`). */
  readonly loginEntryRoutes: readonly AuthCustodyRoute[]
  /** Origins observed speaking an IdP wire protocol (`ObservedAuthCustodyFacts.idpOrigins`). */
  readonly idpOrigins: readonly string[]
  /** Credentialless control vs. persona baseline of the same operation; `null` = no anonymous control recorded. */
  readonly anonControl: AnonControlRedirect | null
}

/** Which host fact attested the target as an auth sink. */
export type AuthSinkBasis =
  | 'auth_wire_grammar'
  | 'verified_login_target'
  | 'login_entry_route'
  | 'idp_origin'
  | 'anon_control_location'

const HTTP_REDIRECT_MIN = 300
const HTTP_REDIRECT_END = 400
const HTTP_SUCCESS_MIN = 200

/** OAuth 2.0 authorization request / SAML 2.0 message by protocol grammar alone (any origin, e.g. an external IdP). */
export function authWireGrammarSink(target: string, base: string): boolean {
  const url = URL.parse(target, base)?.href
  if (url === undefined) return false
  const kind = matchAuthWireSink({ method: 'GET', url, body: null })?.kind
  return kind === 'oauth2_authorization_request' || kind === 'saml2_message'
}

function canonicalHttpOrigin(raw: string): string | null {
  const url = URL.parse(raw.trim())
  if (!url || (url.protocol !== 'http:' && url.protocol !== 'https:')) return null
  return url.origin
}

/** WHATWG resolution of a reference against the operation origin; only an http(s) URL without control chars. */
function resolveHttpRef(raw: string, origin: string): URL | null {
  const ref = raw.trim()
  if (!ref || [...ref].some(ch => ch === '\r' || ch === '\n' || ch === '\0')) return null
  const url = URL.parse(ref, `${origin}/`)
  return url && (url.protocol === 'http:' || url.protocol === 'https:') ? url : null
}

const isRedirectStatus = (status: number): boolean =>
  Number.isInteger(status) && status >= HTTP_REDIRECT_MIN && status < HTTP_REDIRECT_END

/** A `Location` is dereferenced with `GET`: only a `GET` custody route on the exact origin + path is that sink. */
const routeMatches = (routes: readonly AuthCustodyRoute[], url: URL): boolean =>
  routes.some(r => r.method === 'GET' && r.origin === url.origin && r.path === url.pathname)

function anonControlDifferential(
  witness: AnonControlRedirect,
  target: URL,
  origin: string,
): boolean {
  const { anon, baseline } = witness
  if (!isRedirectStatus(anon.status)) return false
  if (resolveHttpRef(anon.location, origin)?.href !== target.href) return false
  // The persona baseline was served the operation (2xx), so the anonymous bounce is the auth differential itself.
  return (
    Number.isInteger(baseline.status) &&
    baseline.status >= HTTP_SUCCESS_MIN &&
    baseline.status < HTTP_REDIRECT_MIN
  )
}

/**
 * Host fact attesting `target` as an auth sink for the custody's operation, or `null` when none does (fail-closed). The
 * canonical positional floor (`isAuthRedirectTarget` in `next-flight.ts`) stays the caller's; this only adds custody.
 */
export function custodyAuthSinkBasis(
  target: string,
  custody: AuthSinkCustody,
): AuthSinkBasis | null {
  const origin = canonicalHttpOrigin(custody.requestOrigin)
  if (origin === null) return null
  const url = resolveHttpRef(target, origin)
  if (url === null) return null
  if (authWireGrammarSink(url.href, `${origin}/`)) return 'auth_wire_grammar'
  if (routeMatches(custody.verifiedLoginTargets, url)) return 'verified_login_target'
  if (routeMatches(custody.loginEntryRoutes, url)) return 'login_entry_route'
  if (url.origin !== origin && custody.idpOrigins.includes(url.origin)) return 'idp_origin'
  if (custody.anonControl && anonControlDifferential(custody.anonControl, url, origin))
    return 'anon_control_location'
  return null
}
