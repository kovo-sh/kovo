/**
 * How the case-file indexes of a run's recorded rows (`judged-observed-denials.ts`, `judged-redirect-denials.ts`) join a
 * row to its origin, its declared route and its persona's authority: one reading, so no two of them disagree on a row.
 */
import { leadDispatchOf, routeReaderOf, type RouteReader } from '../core/url/lead-operation-key.ts'
import { erasedRoute } from '../core/url/route-shape.ts'
import type { GridRoute } from '../engine/proxy-grid.ts'
import { splitOperationSuffix } from '../protocol/operation-key.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { RunWireSummary } from '../verify/leads/run-wire-rows.ts'
import type { RunAuthority } from '../verify/policy-corroboration/state-pollution.ts'
import type { KisFact } from '../verify/replay/kernel-input-snapshot.ts'

export const originOf = (raw: string | null | undefined): string | null =>
  typeof raw === 'string' && URL.canParse(raw) ? new URL(raw).origin : null

type RowRequest = Pick<RunWireSummary, 'id' | 'origin' | 'method' | 'pathAndQuery'>

/**
 * Whether a flip of `handle`'s authority bears on the row's own answer: one of the row's universe, with a write behind it
 * that ran before the row. An answer recorded before every such write shows the policy as it stood, so it is kept. A row
 * the run's authority record does not hold has no place in it, so every flip bears on it (fail closed).
 */
export function flippedReaderOf(
  flips: RunAuthority['flips'],
): (handle: string, row: RowRequest) => boolean {
  return (handle, { id, origin, method, pathAndQuery }) => {
    const path = pathAndQuery.split('?', 1)[0]!
    const actor = { actorPersona: handle, actorTenant: null }
    const at: KisFact = { exchangeId: id, seq: null, origin, method, path, status: 0, ...actor }
    return flips([at]).kind === 'flipped'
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

/** One recorded side of a sibling denial: its declared route, its decoded protocol call and the path it was sent to. */
interface RecordedOperation {
  readonly method: string
  readonly routeTemplate: string
  readonly opId: string
  readonly pathAndQuery: string
}

/**
 * Whether an exchange is of the lead's own operation, which the case timeline already carries. A front controller names the
 * operation in its query (`/index.php?page=records`), often on a route declared without one, so the sent path is read too.
 */
export function ownOperationOf(
  lead: Pick<StoredVerificationLead, 'method' | 'pathTemplate'>,
): (recorded: RecordedOperation) => boolean {
  const own = erasedRoute(lead.pathTemplate)
  const leadOpId = splitOperationSuffix(lead.pathTemplate).opId
  const leadDispatch = leadDispatchOf(lead.method, lead.pathTemplate)
  // A side naming no protocol call or no dispatch may be any of the endpoint, so it counts as the lead's own (fail closed).
  const mayBeSame = (a: string, b: string): boolean => a === '' || b === '' || a === b
  return ({ method, routeTemplate, opId, pathAndQuery }) =>
    method === lead.method.toUpperCase() &&
    erasedRoute(routeTemplate) === own &&
    mayBeSame(leadOpId, opId) &&
    mayBeSame(
      leadDispatch,
      leadDispatchOf(method, routeTemplate) || leadDispatchOf(method, pathAndQuery),
    )
}
