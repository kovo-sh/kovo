/**
 * The literal words of a declared route. A concrete path never tells a static word from a letters-only token
 * (`/join/xkqvbmzt`), so only a template the app's own spec or source declares does. Pure over host facts.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import type {
  RuntimeTemplateProvenance,
  RuntimeWireTemplate,
} from '../../core/ports/kovo-scan-runtime-http.ts'
import { routeReaderOf } from '../../core/url/lead-operation-key.ts'
import { erasedRoute, matchesTemplate } from '../../core/url/route-shape.ts'
import type { SurfaceOperationRecord } from '../../core/coverage/surface-ledger-types.ts'
import { opaqueRun } from '../../kernel/support/tenancy-foreign-fork.ts'
import type { DeclaredProbeRoute } from '../../kernel/support/tenancy-types.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import { decodedRequestOf } from './wire-request.ts'

/**
 * One route the run holds, and why it holds it. `source_attested`: a worker read it at a `file:line` the host verified,
 * and that file spells its words ({@link sourceSpellsRoute}).
 */
export type HeldRoute = Pick<RuntimeWireTemplate, 'method' | 'pathTemplate'> & {
  readonly origin: string
  readonly provenance: RuntimeTemplateProvenance | 'source_attested'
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

/** Whether the app's own spec or source wrote the template. A `captured` one folds recorded paths: its literals may be tokens. */
function writtenByApp({ provenance }: HeldRoute): boolean {
  switch (provenance) {
    case 'declared':
    case 'source_attested':
      return true
    case 'captured':
    case 'placeholder':
      return false
    default:
      return assertNever(provenance, 'HeldRoute.provenance')
  }
}

/** Reads the routes the app wrote ({@link writtenByApp}) alone. */
export function declaredRouteReaderOf(routes: readonly HeldRoute[]): DeclaredRouteReader {
  const byOperation = Map.groupBy(routes.filter(writtenByApp), r =>
    operationKeyOf(r.origin, r.method),
  )
  const declared = new Map(
    [...byOperation].map(([key, held]) => [key, routeReaderOf(held.map(r => r.pathTemplate))]),
  )
  return request => {
    const routeOf = declared.get(operationKeyOf(request.origin, request.method))
    const url = routeOf === undefined ? null : reachedUrlOf(request.path)
    if (routeOf === undefined || url === null) return null
    const route = routeOf(url.pathname, decodedRequestOf(request).opId)
    return route.kind === 'unique' ? route.template : null
  }
}

const segmentsOf = (path: string): string[] => path.split('/').filter(Boolean)

/** The routes a run's workers read in the source whose words the host found there too (`spelledInSource`). */
export const spelledRoutesOf = (
  operations: readonly Pick<SurfaceOperationRecord, 'identity' | 'sources' | 'spelledInSource'>[],
): readonly HeldRoute[] =>
  operations
    .filter(o => o.sources.includes('source_attested') && o.spelledInSource)
    .map(({ identity: { origin, operation } }) => ({
      ...{ origin, method: operation.method, pathTemplate: operation.template },
      provenance: 'source_attested' as const,
    }))

/**
 * The declared route of an anonymous probe, sealed for the confirmation kernel: each segment the one declared template
 * spells, `null` for a parameter. A word counts only when every declared route of that operation the path also fits
 * spells it there: beside `/share/:token`, a `/share/<word>` read in a seed file may name an issued token. A word too
 * short for {@link sourceSpellsRoute} to look up is only the worker's word, so it counts from a spec alone.
 */
export function declaredProbeRouteOf(
  probe: KisFact,
  routes: readonly HeldRoute[],
): DeclaredProbeRoute {
  const template = declaredRouteReaderOf(routes)(probe)
  const url = template === null ? null : reachedUrlOf(probe.path)
  if (template === null || url === null) return { kind: 'unattested' }
  const operation = operationKeyOf(probe.origin, probe.method)
  const fitting = routes
    .filter(r => writtenByApp(r) && operationKeyOf(r.origin, r.method) === operation)
    .filter(r => matchesTemplate(r.pathTemplate, url.pathname))
    .map(r => ({ words: segmentsOf(erasedRoute(r.pathTemplate)), provenance: r.provenance }))
  const inSpec = fitting.some(r => r.provenance === 'declared')
  const segments = segmentsOf(erasedRoute(template)).map((word, i) =>
    word !== '{id}' &&
    fitting.every(r => r.words[i] === word) &&
    (inSpec || opaqueRun(word.toLowerCase()))
      ? word
      : null,
  )
  return segments.length === 0 ? { kind: 'unattested' } : { kind: 'attested', segments }
}

/**
 * Whether the source file a worker anchored a route at spells every word of it that could be a token (`opaqueRun`), in its
 * text or its own path (file-based routing). The anchor proves a line exists, not what the worker says it routes: a value
 * the running app minted is in no source file. A short word (`api`, a mount declared elsewhere) redeems nothing.
 */
export function sourceSpellsRoute(
  pathTemplate: string,
  file: { readonly path: string; readonly lines: readonly string[] },
): boolean {
  const text = [file.path, ...file.lines].join('\n')
  return segmentsOf(erasedRoute(pathTemplate)).every(
    word => word === '{id}' || !opaqueRun(word.toLowerCase()) || text.includes(word),
  )
}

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

/**
 * A query value that is a link into the request's own origin (`?next=/admin/settings`), without the segments the declared
 * route it leads to spells out. The link is read as the safe read that carried it, so one on a write stays as sent. So does
 * any value that is no rooted path, a link to another host (`//host/path`) and one to no declared route.
 */
export function linkWithoutDeclaredWords(
  link: string,
  request: KisFact,
  routes: DeclaredRouteReader,
): string {
  if (!isSafeMethod(request.method) || !link.startsWith('/')) return link
  if (reachedUrlOf(link)?.origin !== PATH_BASE) return link
  const {
    query: _query,
    queryPairs: _pairs,
    requestBody: _body,
    requestHeaders: _headers,
    ...sent
  } = request
  return pathWithoutDeclaredWords({ ...sent, path: link }, routes)
}
