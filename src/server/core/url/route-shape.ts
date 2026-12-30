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
import { isPlaceholderSegment, routeSegmentOf, type SegmentKind } from './route-template.ts'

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
 * Segment-wise template join: every parameter segment of `template` matches exactly one non-empty concrete segment, a
 * catch-all that ends it matches every segment left (`/auth/[...rest]` matches `/auth/callback/x`), every literal segment matches its kernel-view equal (`42` == `43` == `:id`; literals
 * compare case-sensitively). `/orgs/{orgId}/items/:itemId` matches `/orgs/42/items/99`.
 */
export function matchesTemplate(template: string, concretePath: string): boolean {
  return segmentsMatch(templateSegmentsOf(template), pathSegments(kernelRoute(concretePath)))
}

interface TemplateSegments {
  /** What each segment accepts: the kernel view of a literal, or `null` for any one segment. */
  readonly head: readonly (string | null)[]
  /** Fewest segments the catch-all after `head` takes (`null`: the template ends with `head`). */
  readonly restMin: 0 | 1 | null
}

const templateSegmentsOf = (template: string): TemplateSegments => {
  const segments = pathSegments(template)
  const last = segments.length === 0 ? null : routeSegmentOf(segments.at(-1)!)
  const restMin = last?.kind === 'catch_all' ? last.min : null
  const accepts = (seg: string): string | null => {
    const kind: SegmentKind = routeSegmentOf(seg).kind
    return kind !== 'literal' ? null : isKernelIdSegment(seg) ? ':id' : seg
  }
  return { head: (restMin === null ? segments : segments.slice(0, -1)).map(accepts), restMin }
}

const segmentsMatch = (
  { head, restMin }: TemplateSegments,
  concrete: readonly string[],
): boolean =>
  (restMin === null
    ? concrete.length === head.length
    : concrete.length >= head.length + restMin) &&
  head.every((seg, i) => (seg === null ? concrete[i]!.length > 0 : seg === concrete[i]))

/** Whether `a` names one path shape where the catch-all `b` takes any: it spells every literal of `b` at its place. */
const isNarrower = (a: TemplateSegments, b: TemplateSegments): boolean =>
  a.restMin === null &&
  b.restMin !== null &&
  b.head.every((seg, i) => seg === null || seg === a.head[i])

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

interface RankedTemplate {
  readonly template: string
  readonly identity: string
  readonly rank: number
  readonly segments: TemplateSegments
}

/**
 * A resolver over a declared set, each template decoded once: the single most literal template matching a concrete path
 * (query / fragment ignored), as in any router. Two spellings of one route (`{param}` and `:id`) never tie; two different
 * routes of equal rank do, and resolve to `ambiguous`; a catch-all yields to the parameter route it also covers.
 */
export function uniqueRouteTemplateResolverOf(
  templates: Iterable<string>,
): (concretePath: string) => RouteTemplateResolution {
  // By segment count (`null`: catch-alls, which take many), in declared order.
  const declared = Map.groupBy(
    Array.from(templates, template => ({ template, segments: templateSegmentsOf(template) })),
    ({ segments: { head, restMin } }) => (restMin === null ? head.length : null),
  )
  /** Only a template some path matched is ranked. */
  const ranked = new Map<string, RankedTemplate>()
  const rankedOf = (template: string, segments: TemplateSegments): RankedTemplate => {
    const known = ranked.get(template)
    if (known !== undefined) return known
    const rank = literalRankOf(template)
    const read = { template, identity: routeIdentityOf(template), rank, segments }
    ranked.set(template, read)
    return read
  }
  return concretePath => {
    const concrete = pathSegments(kernelRoute(concretePath))
    let best: RankedTemplate | null = null
    let tied = false
    for (const { template, segments } of [
      ...(declared.get(concrete.length) ?? []),
      ...(declared.get(null) ?? []),
    ]) {
      if (!segmentsMatch(segments, concrete)) continue
      const candidate = rankedOf(template, segments)
      if (best === null || candidate.rank > best.rank) {
        best = candidate
        tied = false
      } else if (candidate.rank !== best.rank || isNarrower(best.segments, segments)) continue
      else if (candidate.identity !== best.identity) tied = true
    }
    if (best === null) return { kind: 'unmatched' }
    if (tied) return { kind: 'ambiguous' }
    return { kind: 'unique', template: best.template, identity: best.identity }
  }
}

/** {@link uniqueRouteTemplateResolverOf}, asked once. */
export const resolveUniqueRouteTemplate = (
  templates: Iterable<string>,
  concretePath: string,
): RouteTemplateResolution => uniqueRouteTemplateResolverOf(templates)(concretePath)
