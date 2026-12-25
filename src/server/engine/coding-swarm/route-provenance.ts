/**
 * C3 W1: how the run learned of each discovered `METHOD /template`. One closed map replaces the route ledger's parallel
 * `discovered` / `declaredShapes` / `specShapes` sets: an operation carries exactly one origin, the strongest that named
 * it, and every shape set the coverage queries read is derived from it.
 *
 *   - Only a complete spec (`declared_spec`, `served_spec`) says which paths and writes exist (`specShapesOf`).
 *   - No origin's spelling is rewritten or dropped: the unprobed routes are also listed by origin
 *     (`unprobedRoutesByOriginOf`), so a reader tells a repo or source spelling from one the live deployment showed.
 */
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { operationTemplateOf } from './prove-rejection-disposition.ts'
import { routeShapeKeyOf } from './route-mount-prefix.ts'
import type { UnprobedRoutesByOrigin } from './root-route-probe-coverage.ts'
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

/** Shape keys of every spec-declared route, repo or served: a path among them is a route, never a slug. */
export const specShapesOf = (discovered: DiscoveredRoutes): ReadonlySet<string> =>
  new Set(
    [...discovered].flatMap(([op, origin]) =>
      origin === 'declared_spec' || origin === 'served_spec' ? [routeShapeKeyOf(op)] : [],
    ),
  )

/** The unprobed routes by the origin that named each, ledger order (an origin with none is absent). */
export function unprobedRoutesByOriginOf(
  unprobedRoutes: readonly string[],
  discovered: DiscoveredRoutes,
): UnprobedRoutesByOrigin {
  const out: Partial<Record<DiscoveredRouteOrigin, string[]>> = {}
  for (const op of unprobedRoutes) {
    const origin = discovered.get(op)
    if (origin !== undefined) (out[origin] ??= []).push(op)
  }
  return out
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
