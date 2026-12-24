/**
 * C3 W1: how the run learned of each discovered `METHOD /template`. One closed map replaces the route ledger's parallel
 * `discovered` / `declaredShapes` / `specShapes` sets: an operation carries exactly one origin, the strongest that named
 * it, and every shape set the coverage queries read is derived from it.
 *
 *   - Only `declared_spec` shapes are the spec side of mount inference (`inferDominantMountPrefix`'s `mapShapes`): the
 *     repo spec alone may spell a route without its deployment mount.
 *   - Only origins the host saw on the wire may be the mounted side (`isWireObserved`).
 */
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { routeShapeKeyOf } from './route-mount-prefix.ts'
import { assertNever } from './seam-contracts.ts'
import type { DiscoveredRouteOrigin, NamedRoute } from './swarm-route-ledger-types.ts'

type DiscoveredRoutes = ReadonlyMap<string, DiscoveredRouteOrigin>

/** Strongest is `0`: a later, stronger origin replaces a weaker one; a weaker one never downgrades it. */
function rankOf(origin: DiscoveredRouteOrigin): number {
  switch (origin) {
    case 'declared_spec':
      return 0
    case 'served_spec':
      return 1
    case 'wire_index':
      return 2
    case 'html_form':
      return 3
    default:
      return assertNever(origin, 'DiscoveredRouteOrigin')
  }
}

/** `METHOD /template` of one declared row (a template, never a URL: `new URL` would percent-encode its placeholders). */
export const declaredOpOf = (r: NamedRoute): string =>
  `${canonicalMethod(r.method)} ${normalizePathTemplate(r.pathTemplate)}`

/** Record `op` under `origin` (its strongest one wins, its first-seen position is kept); returns the origin it had. */
export function admitRoute(
  discovered: Map<string, DiscoveredRouteOrigin>,
  op: string,
  origin: DiscoveredRouteOrigin,
): DiscoveredRouteOrigin | null {
  const known = discovered.get(op) ?? null
  if (known === null || rankOf(origin) < rankOf(known)) discovered.set(op, origin)
  return known
}

/** The operations one of `origins` named, first-seen order. */
const opsFrom = (
  discovered: DiscoveredRoutes,
  accepts: (origin: DiscoveredRouteOrigin) => boolean,
): string[] => [...discovered].flatMap(([op, origin]) => (accepts(origin) ? [op] : []))

/** Shape keys of the repo declared-spec routes: the only possibly mount-stripped ones. */
export const declaredShapesOf = (discovered: DiscoveredRoutes): ReadonlySet<string> =>
  new Set(opsFrom(discovered, o => o === 'declared_spec').map(routeShapeKeyOf))

/** Shape keys of every spec-declared route, repo or served: a path among them is a route, never a slug. */
export const specShapesOf = (discovered: DiscoveredRoutes): ReadonlySet<string> =>
  new Set(
    opsFrom(discovered, o => o === 'declared_spec' || o === 'served_spec').map(routeShapeKeyOf),
  )

/** Whether the host received this origin's spelling from the live deployment, so it carries the real mount. */
function isWireObserved(origin: DiscoveredRouteOrigin): boolean {
  switch (origin) {
    case 'served_spec':
    case 'wire_index':
    case 'html_form':
      return true
    case 'declared_spec':
      return false
    default:
      return assertNever(origin, 'DiscoveredRouteOrigin')
  }
}

/** The discovered operations that may attest a deployment mount prefix. */
export const mountEvidenceOf = (discovered: DiscoveredRoutes): string[] =>
  opsFrom(discovered, isWireObserved)
