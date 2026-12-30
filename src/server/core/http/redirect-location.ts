/**
 * Where a `3xx` answer points (`layer: core`, RFC 9110 §10.2.2): its `Location` resolved against the request URL, as one
 * typed fact. Paths fold to a template; of the query only parameter names surface, plus the pairs a script entry on the
 * request's own origin dispatches on (`dispatchPairsOf`), so `/index.php?action=view` and `?action=edit` stay two targets.
 * No other query or fragment value surfaces (authorization codes, `next` URLs).
 */
import { schemaParamNameOf } from '../../protocol/param-name.ts'
import { normalizePathTemplate } from '../url/path-shape.ts'
import { type HeaderBag, headerCI } from './header-read.ts'
import { isAuthRedirectTarget } from './next-flight.ts'
import { dispatchPairsOf } from './request-dispatch-identity.ts'

/** A `Location` no URL parser reads: the redirect stays visible, its target is never guessed. */
export const UNPARSABLE_LOCATION = '(unparsable)'

export type RedirectTargetFact =
  | { readonly kind: 'unparsable'; readonly status: number }
  /** An opaque target (`mailto:`, `data:`) has no route: its scheme alone is the fact. */
  | {
      readonly kind: 'opaque'
      readonly status: number
      readonly scheme: string
      readonly carriesValue: boolean
    }
  | {
      readonly kind: 'route'
      readonly status: number
      readonly relation: 'same_origin' | 'cross_origin'
      readonly origin: string
      readonly pathTemplate: string
      /** `?name=token[&...]` a same-origin script entry dispatches on (`''`: none). */
      readonly dispatch: string
      /** Every query parameter's schema name, brackets kept, sorted; never a value. */
      readonly queryKeys: readonly string[]
      /** The target holds a query, or a fragment of `name=value` pairs. */
      readonly carriesValue: boolean
      /** `sign_in`: the shared wire grammar reads the target as an auth page or an identity provider's request. */
      readonly bounce: 'sign_in' | 'none'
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
    bounce: isAuthRedirectTarget(location, requestOrigin) ? 'sign_in' : 'none',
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
