/**
 * Admission of persona `2xx` GETs into the custody's run-bounded candidate store. The store keeps exact requests
 * (template AND query), yet its budget is shared fairly between routes: once full, a route holding many queries
 * (`?page=1..n`) gives up its newest one to a route holding fewer, so no route is starved by another's queries.
 * Refused pages share the budget and are given up first.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import type { LivenessTemplate } from './persona-custody-host.ts'
import { carrierOf, type KnownGetStores, livenessOf } from './persona-death-corroboration.ts'
import { livenessKey, livenessRouteKey, searchOf } from './persona-liveness-request.ts'

/** The route part of a stored `livenessKey` (its exact query cut off). */
const routeKeyOf = (key: string, t: LivenessTemplate): string =>
  key.slice(0, key.length - searchOf(t.pathAndQuery).length)

/** The newest query of the route holding the most queries, when that route holds at least two more than `route`. */
function displaceable(
  okGets: ReadonlyMap<string, LivenessTemplate>,
  route: string,
): string | undefined {
  const held = new Map<string, { count: number; newest: string }>()
  for (const [key, t] of okGets) {
    const of = routeKeyOf(key, t)
    held.set(of, { count: (held.get(of)?.count ?? 0) + 1, newest: key })
  }
  let most = { count: (held.get(route)?.count ?? 0) + 1, newest: undefined as string | undefined }
  for (const entry of held.values()) if (entry.count > most.count) most = entry
  return most.newest
}

/** Record `x` unless known. `false` = the full budget lost a candidate (`x` itself, or the query it displaced). */
export function admitOkGet({ okGets, refusedGets }: KnownGetStores, x: CustodyExchange): boolean {
  const key = livenessKey(x.personaKey, x)
  if (okGets.has(key)) return true
  refusedGets.delete(key)
  const full = okGets.size + refusedGets.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates
  const [oldestRefused] = refusedGets.keys()
  if (full && oldestRefused !== undefined) refusedGets.delete(oldestRefused)
  else if (full) {
    const displaced = displaceable(okGets, livenessRouteKey(x.personaKey, x.template))
    if (displaced === undefined) return false
    okGets.delete(displaced)
  }
  okGets.set(key, { ...livenessOf(x), carrier: carrierOf(x) })
  return !full
}
