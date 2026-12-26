/**
 * Route-breaker scopes and the circuit keys derived from them. Split out of `broker-types.ts` (behavior-preserving),
 * which re-exports every public symbol here.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'

/** Route-breaker scope: a bare string is a GET template; objects add the method and Next.js Server Action selector. */
export type RouteScope =
  | string
  | { readonly template: string; readonly method: string; readonly selector?: string | null }
export const routeScopeTemplate = (r: RouteScope): string =>
  typeof r === 'string' ? r : r.template
/** `(origin, template, method[, selector])` key so `POST /` Server Actions never trip `GET /` or each other (HEAD shares GET). */
export function routeCircuitKey(origin: CanonicalOrigin, r: RouteScope): string {
  const m = typeof r === 'string' ? 'GET' : r.method.toUpperCase(),
    sel = typeof r === 'string' ? '' : (r.selector ?? '').slice(0, 96)
  return `${origin}\0${routeScopeTemplate(r)}\0${m === 'HEAD' ? 'GET' : m}${sel ? `\0${sel}` : ''}`
}
export const routeScopeLabel = (r: RouteScope): string =>
  typeof r === 'string'
    ? r
    : `${r.method.toUpperCase()} ${r.template}${r.selector ? ' (server action)' : ''}`
/** Hop route scope from the outbound method + headers (the `Next-Action` selector only on POST). */
export function routeScopeForHop(method: string, pathname: string, headers: HeaderBag): RouteScope {
  const sel =
    method.toUpperCase() === 'POST'
      ? Object.entries(headers ?? {})
          .find(([k]) => k.toLowerCase() === 'next-action')?.[1]
          ?.trim()
      : undefined
  return { template: routeTemplateForPath(pathname), method, ...(sel ? { selector: sel } : {}) }
}

/**
 * Stable `(origin, routeTemplate)` circuit key: the canonical `normalizeRouteTemplate` (case-folded) with every
 * collapsed dynamic segment rendered as `*`.
 */
export function routeTemplateForPath(pathname: string): string {
  return normalizeRouteTemplate(pathname, { preserveCase: false })
    .split('/')
    .map(seg => (seg === ':id' ? '*' : seg))
    .join('/')
}
