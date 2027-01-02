/**
 * Redirect-away leaf (pure, sync, zero I/O) shared by `browser_sso` and `browser_clickjacking`: whether a host-recorded
 * `3xx` answer sent an anonymous caller AWAY from the endpoint it asked for, so the redirect is the server's refusal to
 * serve that endpoint; and, on top of it, whether an anonymous control withheld a private canary (`anonymousControlOf`).
 */
import { normRedirectPath } from '../../core/http/canonical-path-redirect.ts'
import { authSinkPathKind, isAuthRedirectTarget } from '../../core/http/next-flight.ts'
import { foldOutcome, foldStatus, outcomeIsClientRejection } from '../../protocol/wire-outcome.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import {
  headerValues,
  httpUrlOf,
  losslessBodyText,
  type RecordedBody,
  type RecordedHeaders,
} from './browser-stack-custody.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { compareSchemefulSite } from './schemeful-site.ts'

/** The recorded facts a redirect is read from. */
export interface RedirectAnswer {
  readonly url: string
  readonly status: number
  readonly responseHeaders: RecordedHeaders
}

/** One readable redirect hop: its raw `Location` line and the URL it resolves to. */
export interface RedirectHop {
  readonly raw: string
  readonly target: URL
}

/** An answer's one `Location` (raw line + resolved URL); `null`: not a 3xx, unreadable, or not exactly one hop. */
export function redirectHop(answer: RedirectAnswer): RedirectHop | null {
  const request = httpUrlOf(answer.url)
  const locations = headerValues(answer.responseHeaders, 'location')
  const refreshes = headerValues(answer.responseHeaders, 'refresh')
  if (request === null || locations === null || refreshes === null) return null
  if (locations.length !== 1 || refreshes.length !== 0) return null
  const raw = locations[0]!
  const o = foldOutcome(
    {
      status: answer.status,
      pathAndQuery: request.pathname + request.search,
      responseHeaders: { location: raw },
    },
    { envelope: false },
  )
  // RFC 3986 §5.2: a relative reference resolves against the request target, never the bare origin.
  const target = o.kind === 'redirect' ? URL.parse(raw.trim(), request) : null
  return target === null ? null : { raw, target }
}

/**
 * The normalized `path` ends, under any mount, in a sign-in page only this refusal reads: the REST page whose form creates
 * a session (`/session/new`), `/wp-login.php` or `/anmelden`. They stay out of the shared auth-page table, which also
 * decides whether a write was turned away: `/anmelden` is an enrolment page too, and a stored enrolment may land on it.
 */
function endsInOwnSignInPage(path: string): boolean {
  const [parent, page] = path.split('/').slice(-2)
  if (page === 'wp-login.php' || page === 'anmelden') return true
  return page === 'new' && (parent === 'session' || parent === 'sessions')
}

/**
 * A `3xx` answer is the server's refusal to serve the endpoint when it sends the caller to sign in: its one `Location` (no
 * `Refresh`) lands on an http(s) target schemefully same-site to `siteOrigin` which the shared auth-redirect codec
 * (`isAuthRedirectTarget`) reads as an auth page, on another path than the request. An app keeps its sign-in page under any
 * mount, its own path included (`/admin/settings` -> `/admin/login`, `/account` -> `/account/login`), so the landing page
 * name is read on its own too, as are the pages only this refusal knows (`endsInOwnSignInPage`). Any other hop (a
 * consent page, a locale or mount bounce, a default or child page) may serve the same public content, so it stays
 * inconclusive, as does a cross-site hop.
 */
export function redirectAwayTarget(
  hop: Pick<RedirectHop, 'target'>,
  answer: Pick<RedirectAnswer, 'url'>,
  siteOrigin: string,
): boolean {
  const request = httpUrlOf(answer.url)
  const { target } = hop
  if (request === null || (target.protocol !== 'http:' && target.protocol !== 'https:'))
    return false
  const site = compareSchemefulSite(target.origin, siteOrigin).kind
  if (site !== 'same-origin' && site !== 'same-site') return false
  const reqPath = normRedirectPath(request.pathname)
  const locPath = normRedirectPath(target.pathname)
  // The same endpoint again: itself, or a prefixed canonicalization of it.
  if (locPath === reqPath || (reqPath !== '/' && locPath.endsWith(reqPath))) return false
  // A public sign-in page that opens one of its own steps (`/login` -> `/login/sso`) refused nothing.
  const asksSignIn = authSinkPathKind(reqPath) === 'login_challenge' || endsInOwnSignInPage(reqPath)
  if (locPath.startsWith(`${reqPath}/`) && asksSignIn) return false
  const page = locPath.slice(locPath.lastIndexOf('/'))
  return (
    isAuthRedirectTarget(target.href, target.origin) ||
    authSinkPathKind(page) !== null ||
    endsInOwnSignInPage(locPath)
  )
}

export const is2xx = (s: unknown): boolean => typeof s === 'number' && isHttp2xx(s)
/**
 * An anonymous baseline status that is the server's decision about the artifact-less request: a 2xx read or a 4xx
 * client rejection (400 invalid grant, 401 / 403 / 404 refusal). A throttled (429), failed (5xx) or non-integer status
 * is inconclusive: it never proves the endpoint withholds the canary from anonymous callers. A 3xx is judged by
 * `redirectAwayTarget`.
 */
const authoritativeAnonymousControl = (s: unknown): boolean => {
  if (is2xx(s)) return true
  const o = foldStatus(typeof s === 'number' ? s : null)
  return o.kind !== 'throttled' && outcomeIsClientRejection(o)
}

/**
 * Whether the anonymous control `answer` withheld the private canary: its body, every `Location` / `Refresh` line (on any
 * status) and the resolved target never carry it, and the answer is the server's decision (an authoritative status, or a redirect sending the caller away).
 */
export function anonymousControlOf(
  answer: RedirectAnswer & { readonly responseEntity: RecordedBody },
  canary: string,
  siteOrigin: string,
): 'withheld' | 'leaks' | 'unreadable' | 'inconclusive' {
  const text = losslessBodyText(answer.responseEntity)
  if (text === null) return 'unreadable'
  if (carriesCanaryBytes(text, canary)) return 'leaks'
  const locations = headerValues(answer.responseHeaders, 'location')
  const refreshes = headerValues(answer.responseHeaders, 'refresh')
  if (locations === null || refreshes === null) return 'unreadable'
  if ([...locations, ...refreshes].some(v => carriesCanaryBytes(v, canary))) return 'leaks'
  const hop = redirectHop(answer)
  if (hop === null)
    return authoritativeAnonymousControl(answer.status) ? 'withheld' : 'inconclusive'
  if (carriesCanaryBytes(hop.target.href, canary)) return 'leaks'
  return redirectAwayTarget(hop, answer, siteOrigin) ? 'withheld' : 'inconclusive'
}
