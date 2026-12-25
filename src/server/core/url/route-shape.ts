/**
 * Param-preserving route shape (pure core leaf). The canonical view keeps every template placeholder name intact
 * (`{orgId}`, `:itemId`, `[slug]`, `<int:id>`, `*`) so model-facing catalogs reason over the app's own parameter
 * vocabulary; derived views give the `{id}`-erased family shape and the kernel `:id` shape (delegated verbatim to
 * the untouched `normalizePathTemplate`). `matchesTemplate` joins a template to a concrete request path, and
 * `resolveUniqueRouteTemplate` picks the one route of a declared set a concrete path names.
 *
 * Kernel-importable: never import `exact-operation.ts` (or anything else reaching `node:http`) from here.
 */
import { splitOperationSuffix, withOperationSuffix } from '../../protocol/operation-key.ts'
import { normalizePathTemplate } from './path-shape.ts'
import { isPlaceholderSegment } from './route-template.ts'

const REPEATED_SLASH_RE = /\/{2,}/g

/** A concrete segment the kernel normalizer folds to `:id` (UUID / numeric / long hex token). */
const isKernelIdSegment = (segment: string): boolean =>
  normalizePathTemplate(`/${segment}`) === '/:id'

/** Path segments with query / fragment (`#opId`) stripped and repeated / trailing slashes collapsed. */
function pathSegments(path: string): string[] {
  const cut = path.search(/[?#]/)
  const pathname = cut === -1 ? path : path.slice(0, cut)
  return pathname.replace(REPEATED_SLASH_RE, '/').split('/').filter(Boolean)
}

/**
 * Canonical param-preserving route: placeholder segments verbatim, concrete id segments (kernel id shapes) folded to
 * `{id}`, every literal segment unchanged. `/orgs/{orgId}/items/42?x=1` -> `/orgs/{orgId}/items/{id}`.
 */
export function canonicalRoute(path: string): string {
  const segments = pathSegments(path).map(s =>
    !isPlaceholderSegment(s) && isKernelIdSegment(s) ? '{id}' : s,
  )
  return `/${segments.join('/')}`
}

/** `{id}`-erased view of the canonical route: every placeholder (named or folded) becomes `{id}`. */
export function erasedRoute(path: string): string {
  return `/${pathSegments(canonicalRoute(path))
    .map(s => (isPlaceholderSegment(s) ? '{id}' : s))
    .join('/')}`
}

/** Kernel view: delegates verbatim to the untouched kernel normalizer (`normalizePathTemplate`). */
export function kernelRoute(path: string): string {
  return normalizePathTemplate(path)
}

/**
 * Segment-wise template join: equal segment counts, every placeholder segment of `template` matches exactly one
 * non-empty concrete segment, every literal segment matches its kernel-view equal (`42` == `43` == `:id`; literals
 * compare case-sensitively). `/orgs/{orgId}/items/:itemId` matches `/orgs/42/items/99`.
 */
export function matchesTemplate(template: string, concretePath: string): boolean {
  const tpl = pathSegments(template)
  const concrete = pathSegments(kernelRoute(concretePath))
  if (tpl.length !== concrete.length) return false
  return tpl.every((seg, i) => {
    const actual = concrete[i]!
    if (isPlaceholderSegment(seg)) return actual.length > 0
    return (isKernelIdSegment(seg) ? ':id' : seg) === actual
  })
}

/**
 * The route a template names, whatever its placeholder spelling (`/items/{itemId}` is `/items/:id`). A dispatch query
 * and a protocol opId (`/graphql#gql:query:me`) stay part of it: operations sharing one URL are different routes.
 */
function routeIdentityOf(template: string): string {
  const { path, opId } = splitOperationSuffix(template)
  const query = path.indexOf('?')
  return withOperationSuffix(`${erasedRoute(path)}${query === -1 ? '' : path.slice(query)}`, opId)
}

/** Literal (non-placeholder) segments of a template: the router precedence rank. */
const literalRankOf = (template: string): number =>
  pathSegments(erasedRoute(template)).filter(s => s !== '{id}').length

/** Which declared route a concrete path names; only `unique` identifies one. */
export type RouteTemplateResolution =
  /** `template`: the first declared spelling that matched; `identity`: equal for every spelling of that route. */
  | { readonly kind: 'unique'; readonly template: string; readonly identity: string }
  | { readonly kind: 'unmatched' }
  /** Equally literal DIFFERENT routes match: the path alone cannot tell them apart. */
  | { readonly kind: 'ambiguous' }

/**
 * The single most literal template matching `concretePath` (query / fragment ignored), as in any router. Two spellings
 * of one route (`{param}` and `:id`) never tie; two different routes of equal rank do, and resolve to `ambiguous`.
 */
export function resolveUniqueRouteTemplate(
  templates: Iterable<string>,
  concretePath: string,
): RouteTemplateResolution {
  let best: { template: string; identity: string; rank: number } | null = null
  let tied = false
  for (const template of templates) {
    if (!matchesTemplate(template, concretePath)) continue
    const rank = literalRankOf(template)
    const identity = routeIdentityOf(template)
    if (best === null || rank > best.rank) {
      best = { template, identity, rank }
      tied = false
    } else if (rank === best.rank && identity !== best.identity) tied = true
  }
  if (best === null) return { kind: 'unmatched' }
  if (tied) return { kind: 'ambiguous' }
  return { kind: 'unique', template: best.template, identity: best.identity }
}
