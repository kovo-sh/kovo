/**
 * Two pure wire readings the host `anti_abuse_parity` drive shares: the shape alphabet of a token char (so a host-minted
 * stand-in parses like the token it replaces) and the same-origin target of a redirect answer. A server-rendered app
 * refuses a dead session with a redirect to its login route instead of a `401`: that is the same denial when the target
 * is a host-verified login route. Pure: no I/O, clock or randomness.
 */
import type {
  AuthCustodyRoute,
  ObservedAuthCustodyFacts,
} from '../../core/http/auth-custody-facts.ts'
import { foldStatus } from './typed-outcome.ts'

const TOKEN_SHAPE_ALPHABETS = [
  '0123456789',
  'abcdef',
  'ghijklmnopqrstuvwxyz',
  'ABCDEF',
  'GHIJKLMNOPQRSTUVWXYZ',
] as const

/** The shape alphabet of one token char (`null`: anything else, kept verbatim), so a shape-checking route parses both. */
export function tokenShapeAlphabet(c: string): string | null {
  if (c.length !== 1) return null
  return TOKEN_SHAPE_ALPHABETS.find(a => a.includes(c)) ?? null
}

/** The request a redirect answers: its route and the raw request target a relative `Location` resolves against. */
export interface RedirectedRequest {
  readonly route: Pick<AuthCustodyRoute, 'origin' | 'path'>
  readonly target: string
}
/** The same-origin target of a `3xx` answer to `request` (`null`: no redirect, unreadable, off-origin, userinfo). */
function sameOriginRedirect(
  status: number | null,
  location: string | null,
  request: RedirectedRequest,
): URL | null {
  const raw = location?.trim()
  if (!raw || foldStatus(status).kind !== 'redirect') return null
  const { origin } = request.route
  const base = `${origin}${request.target}`
  if (!URL.canParse(raw, base)) return null
  const url = new URL(raw, base)
  return url.origin === origin && !url.username && !url.password ? url : null
}

const locationKey = (at: Pick<AuthCustodyRoute, 'origin' | 'path'>): string =>
  JSON.stringify([at.origin, at.path])
/** Observed custody lists this location under any method (a custody lookup, never a control paired with a probe). */
const custodyLists = (
  routes: readonly AuthCustodyRoute[],
  at: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): boolean => routes.some(r => locationKey(r) === locationKey(at))

/**
 * The answer to `request` redirects to a host-verified login route. `request` itself is no login route (so never the
 * landing) and no public one; the login page it lands on is usually public: it must render without a session.
 */
export function redirectsToVerifiedLogin(
  answer: { readonly status: number | null; readonly location: string | null },
  request: RedirectedRequest,
  custody: ObservedAuthCustodyFacts,
): boolean {
  const url = sameOriginRedirect(answer.status, answer.location, request)
  return (
    url !== null &&
    custodyLists(custody.verifiedLoginTargets, { origin: url.origin, path: url.pathname }) &&
    !custodyLists([...custody.verifiedLoginTargets, ...custody.publicRoutes], request.route)
  )
}

/** The resolved `origin + pathname + search` of a same-origin redirect answer (`null`: no such answer). */
export function redirectLocation(
  status: number | null,
  location: string | null,
  request: Pick<AuthCustodyRoute, 'origin' | 'path'>,
): string | null {
  const url = sameOriginRedirect(status, location, { route: request, target: request.path })
  return url && `${url.origin}${url.pathname}${url.search}`
}
