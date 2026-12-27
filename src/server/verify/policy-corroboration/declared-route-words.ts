/**
 * The literal words of a declared route. A concrete path never tells a static word from a letters-only token
 * (`/join/xkqvbmzt`), so only a template the app's own spec or source declares does. Pure over host facts.
 */
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { RuntimeWireTemplate } from '../../core/ports/kovo-scan-runtime-http.ts'
import { routeOf } from '../../core/url/lead-operation-key.ts'
import { erasedRoute } from '../../core/url/route-shape.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { decodedRequestOf } from './wire-request.ts'

/** One route the run holds, and why it holds it. */
export type HeldRoute = Pick<RuntimeWireTemplate, 'method' | 'pathTemplate' | 'provenance'> & {
  readonly origin: string
}

/** The one declared template a recorded request names; `null`: none, or a tie between two. */
export type DeclaredRouteReader = (request: KisFact) => string | null

/** No route is declared: every path segment may be a token. */
export const NO_DECLARED_ROUTES: DeclaredRouteReader = () => null

const operationKeyOf = (origin: string, method: string): string =>
  `${normalizeOrigin(origin)} ${method.toUpperCase()}`

/** The path a request reached (dot segments resolved), as {@link pathWithoutDeclaredWords} splits it. */
const PATH_BASE = 'http://base.invalid'
const reachedUrlOf = (path: string): URL | null =>
  URL.canParse(path, PATH_BASE) ? new URL(path, PATH_BASE) : null

/** Reads the `declared` routes alone: a `captured` template folds recorded paths, so its literals may be tokens. */
export function declaredRouteReaderOf(routes: readonly HeldRoute[]): DeclaredRouteReader {
  const declared = Map.groupBy(
    routes.filter(r => r.provenance === 'declared'),
    r => operationKeyOf(r.origin, r.method),
  )
  return request => {
    const held = declared.get(operationKeyOf(request.origin, request.method))
    const url = held === undefined ? null : reachedUrlOf(request.path)
    if (held === undefined || url === null) return null
    const templates = held.map(r => r.pathTemplate)
    const route = routeOf(templates, url.pathname, decodedRequestOf(request).opId)
    return route.kind === 'unique' ? route.template : null
  }
}

const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)

/**
 * The request's path without the segments its declared route spells out. A parameter, an id-shaped literal, the query
 * and the fragment stay, and so does the whole path when no one declared route names it.
 */
export function pathWithoutDeclaredWords(request: KisFact, routes: DeclaredRouteReader): string {
  const template = routes(request)
  const url = template === null ? null : reachedUrlOf(request.path)
  if (template === null || url === null) return request.path
  const words = segmentsOf(erasedRoute(template))
  const segments = segmentsOf(url.pathname)
  if (words.length !== segments.length) return request.path
  const kept = segments.filter((segment, i) => segment !== words[i])
  return `/${kept.join('/')}${url.search}${url.hash}`
}
