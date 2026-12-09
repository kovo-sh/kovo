/**
 * Param-preserving route shape (pure core leaf). The canonical view keeps every template placeholder name intact
 * (`{orgId}`, `:itemId`, `[slug]`, `<int:id>`, `*`) so model-facing catalogs reason over the app's own parameter
 * vocabulary; derived views give the `{id}`-erased family shape and the kernel `:id` shape (delegated verbatim to
 * the untouched `normalizePathTemplate`). `matchesTemplate` joins a template to a concrete request path.
 */
import { normalizePathTemplate } from './path-shape.ts'

/** Template placeholders: `:id`, `[id]`, `[...slug]`, `[[...slug]]`, `{id}`, `<id>` / `<int:id>`, `*` / `*rest`. */
const PLACEHOLDER_SEGMENT_RE = /^(?::.+|\[{1,2}[^\]]+\]{1,2}|\{[^}]+\}|<[^>]+>|\*.*)$/
const REPEATED_SLASH_RE = /\/{2,}/g

const isPlaceholderSegment = (segment: string): boolean => PLACEHOLDER_SEGMENT_RE.test(segment)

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
