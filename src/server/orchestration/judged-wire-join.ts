/**
 * How the case-file indexes of a run's recorded rows (`judged-observed-denials.ts`, `judged-redirect-denials.ts`) join a
 * row to its origin, its declared route and its persona's authority: one reading, so no two of them disagree on a row.
 */
import { routeReaderOf, type RouteReader } from '../core/url/lead-operation-key.ts'
import { erasedRoute } from '../core/url/route-shape.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { WireRow } from '../verify/leads/run-wire-rows.ts'
import type { RunAuthority } from '../verify/policy-corroboration/state-pollution.ts'
import type { KisFact } from '../verify/replay/kernel-input-snapshot.ts'

export const originOf = (raw: string | null | undefined): string | null =>
  typeof raw === 'string' && URL.canParse(raw) ? new URL(raw).origin : null

type RowRequest = Pick<WireRow, 'origin' | 'method' | 'pathAndQuery'>

/**
 * Whether `handle`'s authority over the row's route flipped anywhere in the run, asked once per target. The question names
 * no recorded exchange, so the reader answers for every universe at once (fail closed).
 */
export function flippedReaderOf(
  flips: RunAuthority['flips'],
): (handle: string, row: RowRequest) => boolean {
  const known = new Map<string, boolean>()
  return (handle, { origin, method, pathAndQuery }) => {
    const path = pathAndQuery.split('?', 1)[0]!
    const key = JSON.stringify([handle, origin, path])
    let isFlipped = known.get(key)
    if (isFlipped === undefined) {
      const actor = { actorPersona: handle, actorTenant: null }
      const at: KisFact = { exchangeId: '', seq: null, origin, method, path, status: 0, ...actor }
      isFlipped = flips([at]).kind !== 'none'
      known.set(key, isFlipped)
    }
    return isFlipped
  }
}

/** The run's declared routes, asked for the one a recorded request names (`routeReaderOf`). */
export function declaredRouteReaderOf(
  routes: readonly Pick<GridRoute, 'origin' | 'method' | 'pathTemplate'>[],
): (
  origin: string,
  method: string,
  ...request: Parameters<RouteReader>
) => ReturnType<RouteReader> {
  const routesByOp = new Map<string, string[]>()
  for (const r of routes) {
    const origin = originOf(r.origin)
    if (origin === null) continue
    const key = `${origin} ${r.method.toUpperCase()}`
    const declared = routesByOp.get(key) ?? []
    declared.push(r.pathTemplate)
    routesByOp.set(key, declared)
  }
  const readers = new Map([...routesByOp].map(([key, declared]) => [key, routeReaderOf(declared)]))
  return (origin, method, path, opId) =>
    readers.get(`${origin} ${method}`)?.(path, opId) ?? { kind: 'unmatched' }
}

/** Whether an exchange is of the lead's own operation, which the case timeline already carries. */
export function ownOperationOf(
  lead: Pick<StoredVerificationLead, 'method' | 'pathTemplate'>,
): (method: string, routeTemplate: string, opId: string) => boolean {
  const own = erasedRoute(lead.pathTemplate)
  const leadOpId = splitOperationSuffix(lead.pathTemplate).opId
  // A side naming no protocol call may be any call of the endpoint, so it counts as the lead's own (fail closed).
  return (method, routeTemplate, opId) =>
    method === lead.method.toUpperCase() &&
    erasedRoute(routeTemplate) === own &&
    (leadOpId === '' || opId === '' || leadOpId === opId)
}
