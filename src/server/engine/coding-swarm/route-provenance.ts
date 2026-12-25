/**
 * C3 W1: how the run learned of each discovered `METHOD /template`. One closed map replaces the route ledger's parallel
 * `discovered` / `declaredShapes` / `specShapes` sets: an operation carries exactly one origin, the strongest that named
 * it, and every shape set the coverage queries read is derived from it.
 *
 *   - Only `declared_spec` shapes are the spec side of mount inference (`inferDominantMountPrefix`'s `mapShapes`): the
 *     repo spec alone may spell a route without its deployment mount.
 *   - Only origins the host saw on the wire may be the mounted side (`isWireObserved`): a route read out of source is a
 *     claim about code, never evidence of where the deployment mounts it.
 *   - A `source_attested` route the wire only ever answered `404` is a dead source path (`deadSourceRoutesOf`).
 */
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { operationTemplateOf } from '../../core/url/lead-operation-key.ts'
import { operationShapeKeyOf } from './route-ledger-operation.ts'
import { opShapeOf } from './route-write-siblings.ts'
import { routeShapeKeyOf } from './route-mount-prefix.ts'
import { assertNever } from './seam-contracts.ts'
import type {
  DiscoveredRouteOrigin,
  LedgerPersona,
  NamedRoute,
} from './swarm-route-ledger-types.ts'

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
    case 'source_attested':
      return 4
    default:
      return assertNever(origin, 'DiscoveredRouteOrigin')
  }
}

/** `METHOD /template[?dispatch][#protocol-op]` of one declared row (a template: its placeholders stay verbatim). */
export const declaredOpOf = (r: NamedRoute): string => {
  const method = canonicalMethod(r.method)
  return `${method} ${operationTemplateOf(method, r.pathTemplate)}`
}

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
    case 'source_attested':
      return false
    default:
      return assertNever(origin, 'DiscoveredRouteOrigin')
  }
}

/** The discovered operations that may attest a deployment mount prefix. */
export const mountEvidenceOf = (discovered: DiscoveredRoutes): string[] =>
  opsFrom(discovered, isWireObserved)

/** The ledger's explored operations by `METHOD /template` (only the sighting statuses are read). */
type SightedRoutes = ReadonlyMap<
  string,
  { readonly sightings: ReadonlyMap<string, { readonly status: number }> }
>

/**
 * The dead source paths: `source_attested` operations sent on the wire whose path shape answered nothing but `404` on
 * any method. One non-`404` answer on the shape (a sibling method's included) proves the route is mounted, so a `404` is
 * a missing id and the operation stays owed. A shape a stronger origin also names is never dead, and an unsent operation
 * is not judged. `ops`: the discovered spellings; `sent`: the explored ones (already `notFoundOnlyRoutes` rows).
 */
function deadSourceRoutesOf(
  discovered: DiscoveredRoutes,
  routes: SightedRoutes,
): { readonly ops: ReadonlySet<string>; readonly sent: ReadonlySet<string> } {
  const named = new Set(opsFrom(discovered, o => o !== 'source_attested').map(operationShapeKeyOf))
  const livePaths = new Set<string>()
  const sentBy = new Map<string, string[]>()
  for (const [op, { sightings }] of routes) {
    if ([...sightings.values()].some(s => s.status !== 404)) livePaths.add(opShapeOf(op))
    // An answered operation answers for itself and for the bare transport a source route names.
    for (const key of new Set([operationShapeKeyOf(op), routeShapeKeyOf(op)]))
      sentBy.set(key, [...(sentBy.get(key) ?? []), op])
  }
  const ops = new Set<string>()
  const sent = new Set<string>()
  for (const op of opsFrom(discovered, o => o === 'source_attested')) {
    const key = operationShapeKeyOf(op)
    const answered = sentBy.get(key)
    if (answered === undefined || named.has(key) || livePaths.has(opShapeOf(op))) continue
    ops.add(op)
    for (const s of answered) sent.add(s)
  }
  return { ops, sent }
}

/** The `unprobedRoutesOf` inputs provenance decides, dead source paths drained from both the owed and the mounted side. */
export function owedRoutesOf(
  discovered: DiscoveredRoutes,
  routes: SightedRoutes,
): {
  readonly discovered: readonly string[]
  readonly mountEvidence: readonly string[]
  readonly mapShapes: ReadonlySet<string>
  /** The explored operations that may attest a mount. */
  readonly sent: readonly string[]
} {
  const dead = deadSourceRoutesOf(discovered, routes)
  return {
    discovered: [...discovered.keys()].filter(op => !dead.ops.has(op)),
    mountEvidence: mountEvidenceOf(discovered),
    mapShapes: declaredShapesOf(discovered),
    sent: [...routes.keys()].filter(op => !dead.sent.has(op)),
  }
}

/**
 * A persona's boundary stratum: `tenant=<t>,role=<r>` from the attested roster, `anonymous` for an unauthenticated
 * persona, else `persona=<id>` (an unresolved principal is its own stratum, never guessed).
 */
export function stratumOf(persona: LedgerPersona | undefined, id: string): string {
  if (persona !== undefined && !persona.authenticated) return 'anonymous'
  if (persona === undefined || (persona.tenant === null && persona.role === null))
    return `persona=${id}`
  return `tenant=${persona.tenant ?? '-'},role=${persona.role ?? '-'}`
}
