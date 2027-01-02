/**
 * Where a `3xx` answer points (`layer: core`, RFC 9110 §10.2.2): its `Location` resolved against the request URL, as one
 * typed fact. Paths fold to a template; of the query only parameter names surface, plus the pairs a script entry on the
 * request's own origin dispatches on (`dispatchPairsOf`), so `/index.php?action=view` and `?action=edit` stay two targets.
 * No other query or fragment value surfaces (authorization codes, `next` URLs).
 */
import { schemaParamNameOf } from '../../protocol/param-name.ts'
import { normalizePathTemplate } from '../url/path-shape.ts'
import { type HeaderBag, headerCI } from './header-read.ts'
import {
  setCookieAttributes,
  setCookieDomain,
  setCookieExpiresAt,
  setCookieLines,
  setCookiePrefixAdmits,
} from './html-wire-codec.ts'
import { isAuthRedirectTarget } from './next-flight.ts'
import type { RedirectEffect, RedirectTargetFact } from './redirect-target-types.ts'
import { dispatchPairsOf } from './request-dispatch-identity.ts'

/** A redirect a client follows (RFC 9110 §15.4): never a `304`, which revalidates a cached answer. */
export function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308
}

/** A `Location` no URL parser reads: the redirect stays visible, its target is never guessed. */
export const UNPARSABLE_LOCATION = '(unparsable)'

/**
 * Whether the answer leaves a cookie stored in a user agent (RFC 6265 §5.3). A deletion (empty value, `Max-Age<=0`, past
 * `Expires`) stores none, nor does a line a user agent rejects; the last line of one name, domain and path wins.
 * `Expires` is read against the answer's `Date`, else `undatedAtMs`.
 */
export function storesCookie(headers: HeaderBag, undatedAtMs: number): boolean {
  const answeredAt = Date.parse(headerCI(headers, 'date'))
  const nowMs = Number.isFinite(answeredAt) ? answeredAt : undatedAtMs
  const stored = new Map<string, boolean>()
  for (const line of setCookieLines(headerCI(headers, 'set-cookie'))) {
    const cookie = setCookieAttributes(line)
    if (cookie === null) continue
    const domain = setCookieDomain(cookie)
    if (domain.kind === 'invalid' || !setCookiePrefixAdmits(cookie)) continue
    const isEmpty = cookie.value === '' || cookie.value === '""'
    const isExpired = (setCookieExpiresAt(cookie, nowMs) ?? Infinity) <= nowMs
    const slot = JSON.stringify([cookie.name, domain, cookie.attributes.get('path') ?? null])
    stored.set(slot, !isEmpty && !isExpired)
  }
  return [...stored.values()].includes(true)
}

/** An answer that stores a cookie did more than turn the client away (a sign-in callback issues its session this way). */
function redirectEffectOf(
  headers: HeaderBag,
  location: string,
  requestOrigin: string | null,
): RedirectEffect {
  if (storesCookie(headers, Date.now())) return 'session_cookie_issued'
  return isAuthRedirectTarget(location, requestOrigin) ? 'sign_in_bounce' : 'none'
}

/**
 * The target of one answer; `null` when it is no `3xx` or names no `Location`. `scrub` folds every host-owned value of one
 * host, pathname or query part; a part it changes never surfaces as spelled.
 */
export function redirectTargetOf(
  r: { readonly status: number; readonly headers: HeaderBag; readonly requestUrl: string },
  scrub: (part: string) => string,
): RedirectTargetFact | null {
  const { status } = r
  if (status < 300 || status > 399) return null
  const location = headerCI(r.headers, 'location')
  if (location === '') return null
  const to = URL.parse(location, r.requestUrl)
  if (to === null) return { kind: 'unparsable', status }
  const carriesValue = to.search !== '' || to.hash.includes('=')
  if (!to.pathname.startsWith('/') && to.host === '')
    return { kind: 'opaque', status, scheme: to.protocol, carriesValue }
  const isHostFree = (part: string): boolean => scrub(part) === part
  const requestOrigin = URL.parse(r.requestUrl)?.origin ?? null
  const isSameOrigin = to.origin === requestOrigin
  const pairs = isSameOrigin ? dispatchPairsOf(to).filter(isHostFree) : []
  const names = [...to.searchParams.keys()].filter(name => name !== '')
  const queryKeys = names.map(name => (isHostFree(name) ? schemaParamNameOf(name) : ':id'))
  return {
    kind: 'route',
    status,
    relation: isSameOrigin ? 'same_origin' : 'cross_origin',
    origin: `${to.protocol}//${scrub(to.host)}`,
    pathTemplate: normalizePathTemplate(scrub(to.pathname)),
    dispatch: pairs.length === 0 ? '' : `?${pairs.join('&')}`,
    queryKeys: [...new Set(queryKeys)].sort(),
    carriesValue,
    effect: redirectEffectOf(r.headers, location, requestOrigin),
  }
}

/**
 * The target as a route: `<path template>` on the request's own origin, `<scheme>://<host><path template>` elsewhere, never
 * a query. The surface ledger compares answers and infers mounts by it.
 */
export function locationTemplateOf(to: RedirectTargetFact | null): string | null {
  switch (to?.kind) {
    case undefined:
      return null
    case 'unparsable':
      return UNPARSABLE_LOCATION
    case 'opaque':
      return to.scheme
    case 'route':
      return to.relation === 'same_origin' ? to.pathTemplate : `${to.origin}${to.pathTemplate}`
  }
}

/** The target as an explore row prints it: its route, and the operation its query names there. */
export const shownLocationOf = (to: RedirectTargetFact): string =>
  `${locationTemplateOf(to)}${to.kind === 'route' ? to.dispatch : ''}`
