/**
 * How a worker's text names one operation (`METHOD /path`, `METHOD http://svc-b/path`, or either beside `--origin`), read
 * against the run's approved origins. The ONE reader for `kovo-board route`, `--route` and `declareSource`: an origin that
 * was named is either in scope or a refusal, never dropped and never moved onto the target. Pure.
 */
import { toCanonicalOrigin, type CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { uncoveredNote } from '../../core/scope/uncovered-origins.ts'
import { spelledOperation } from './surface-spelling.ts'
import type { LeadAnchor } from './swarm-board.ts'

declare const inScopeOriginBrand: unique symbol

/** An origin the run is approved to reach; minted only by {@link readScopedOperation}. */
export type InScopeOrigin = CanonicalOrigin & { readonly [inScopeOriginBrand]: true }

export type ScopedOperationSpelling =
  /** The text names no origin: the caller decides what that means (the target for a route, any origin for a lead). */
  | { readonly kind: 'unqualified'; readonly method: string; readonly path: string }
  | {
      readonly kind: 'scoped'
      readonly origin: InScopeOrigin
      readonly method: string
      /** Rooted, its placeholders as spelled. */
      readonly path: string
    }
  | {
      readonly kind: 'refused'
      readonly code: 'invalid_origin' | 'out_of_scope_origin' | 'conflicting_origins'
      readonly reason: string
    }

/** The origin `text` spells and nothing more: userinfo, a path, a query or a fragment beside it is refused, not dropped. */
function bareOriginOf(text: string): CanonicalOrigin | null {
  const url = URL.parse(text)
  if (url === null || url.pathname !== '/') return null
  if (`${url.username}${url.password}${url.search}${url.hash}` !== '') return null
  return toCanonicalOrigin(url.origin)
}

/** `path` split into the origin it is qualified with (`null`: none) and its rooted rest. */
function splitQualifiedPath(path: string): { origin: string | null; path: string } {
  const scheme = path.startsWith('/') ? -1 : path.indexOf('://')
  if (scheme < 0) return { origin: null, path }
  // Sliced, never parsed: a URL parse would percent-encode `{id}`.
  const cuts = ['/', '?', '#'].map(c => path.indexOf(c, scheme + 3)).filter(at => at >= 0)
  const end = Math.min(path.length, ...cuts)
  const rest = path.slice(end)
  return { origin: path.slice(0, end), path: rest.startsWith('/') ? rest : `/${rest}` }
}

/** Read one named operation; `named` is the value of `--origin` (`null`: not given). */
export function readScopedOperation(
  op: { readonly method: string; readonly path: string },
  named: string | null,
  allowed: ReadonlySet<CanonicalOrigin>,
  /** The project's own addresses outside that scope (`uncoveredOriginsOf`): a refusal there says so. */
  uncovered: ReadonlySet<string> = new Set(),
): ScopedOperationSpelling {
  const { method } = op
  const { origin: qualified, path } = splitQualifiedPath(op.path)
  const origins = new Set<CanonicalOrigin>()
  for (const text of [qualified, named]) {
    if (text === null) continue
    const origin = bareOriginOf(text)
    if (origin === null) {
      const reason = `'${text}' is not one origin (scheme://host[:port])`
      return { kind: 'refused', code: 'invalid_origin', reason }
    }
    origins.add(origin)
  }
  const [origin, other] = origins
  if (origin === undefined) return { kind: 'unqualified', method, path }
  if (other !== undefined) {
    const reason = `the route names ${origin} but --origin names ${other}`
    return { kind: 'refused', code: 'conflicting_origins', reason }
  }
  if (!allowed.has(origin)) {
    const inScope = [...allowed].join(', ') || 'none (no run is bound)'
    const reason = `${origin} is out of scope; in-scope origins: ${inScope}${uncoveredNote(origin, uncovered)}`
    return { kind: 'refused', code: 'out_of_scope_origin', reason }
  }
  return { kind: 'scoped', origin: origin as InScopeOrigin, method, path }
}

/** An anchor's route as `--route` takes it back: `METHOD http://svc-b/path` when it names its origin. */
export function anchoredRouteOf({
  origin,
  route,
}: Pick<LeadAnchor, 'origin' | 'route'>): string | null {
  if (origin === null || route === null) return route
  const { method, path } = spelledOperation(route)
  return `${method} ${origin}${path}`
}
