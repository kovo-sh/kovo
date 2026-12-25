/**
 * How the run learned of each discovered `METHOD /template`: an operation carries exactly one origin, the strongest that
 * named it, and is listed as that origin spells it (`RouteLedgerCoverage.discoveredRoutes`); a source route goes under
 * the served specs' one mount (`SwarmRouteLedger.declareSource`).
 */
import { canonicalMethod } from '../../core/http/method-semantics.ts'
import { operationTemplateOf } from '../../core/url/lead-operation-key.ts'
import { assertNever } from './seam-contracts.ts'
import type { DiscoveredRouteOrigin, NamedRoute } from './swarm-route-ledger-types.ts'

/** Strongest is `0`: a later, stronger origin replaces a weaker one; a weaker one never downgrades it. */
function rankOf(origin: DiscoveredRouteOrigin): number {
  switch (origin) {
    case 'declared_spec':
      return 0
    case 'served_spec':
      return 1
    case 'wire_index':
      return 2
    case 'source_attested':
      return 3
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
