/**
 * What one lease of the run's open work holds, its one name, and whether a lead is on the same operation. The board's
 * lease table (`BoardLeadLifecycle`) and its open rows (`board-frontier.ts`) both key by {@link claimNameOf}. A leaf: it
 * imports neither of them, nor `swarm-board.ts`.
 */
import { namesDispatch } from '../../core/coverage/operation-identity.ts'
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  operationPartsOf,
  splitLeadOperationKey,
  surfaceOperationOf,
  type CanonicalOperationKey,
  type PathReading,
} from '../../core/url/lead-operation-key.ts'
import type { DeclaredGraphqlRow } from './declared-graphql-surface.ts'
import { assertNever } from './seam-contracts.ts'
import { withServedIdParams } from './served-id-params.ts'
import { unplacedGraphqlNameOf } from './unplaced-graphql-frontier.ts'

/** One exact operation on the origin that serves it. */
export interface FrontierOperation {
  readonly origin: CanonicalOrigin
  /** As the surface ledger keys it: a declared `?command=approve` or `?source_id` variant is its own operation. */
  readonly route: CanonicalOperationKey
  /** `OpenOperationRow.wireObservedServedIdParams`: each distinct set on one route is a row and a lease of its own. */
  readonly wireObservedServedIdParams: readonly string[]
}

/** What one lease of the open work holds. */
export type BoardClaimTarget =
  | ({ readonly kind: 'operation' } & FrontierOperation)
  | ({ readonly kind: 'unplaced_graphql' } & Pick<
      DeclaredGraphqlRow,
      'opType' | 'field' | 'declaringFile' | 'line'
    >)

/** `METHOD /template[?variant] @origin`. */
export const operationNameOf = ({
  origin,
  route,
  wireObservedServedIdParams,
}: FrontierOperation): string =>
  `${withServedIdParams(route, wireObservedServedIdParams)} @${origin}`

/** A claim's name, as its row prints it and `kovo-board claim` takes it back; unique per row, so it keys the lease. */
export function claimNameOf(target: BoardClaimTarget): string {
  switch (target.kind) {
    case 'operation':
      return operationNameOf(target)
    case 'unplaced_graphql':
      return unplacedGraphqlNameOf(target)
    default:
      return assertNever(target, 'BoardClaimTarget')
  }
}

/**
 * Whether a lead is on this very operation, keyed as its row is (never by wildcard: `/orders/:id` and `/orders/export` are
 * two operations). `routePath` is read first: `route` folds its ids. A posted path may be a route's words or a
 * request's values (`/orders/42`), so either reading may name the row. A bare path names each variant on it; a spelled
 * variant names only itself (`namesDispatch`).
 */
export function leadNamesOperation(
  lead: {
    readonly origin: CanonicalOrigin | null
    readonly route: CanonicalOperationKey | null
    readonly routePath: string | null
  },
  op: { readonly origin: CanonicalOrigin; readonly key: CanonicalOperationKey },
): boolean {
  if (lead.route === null || (lead.origin !== null && lead.origin !== op.origin)) return false
  const { method, path } = splitLeadOperationKey(lead.route)
  const row = operationPartsOf(op.key)
  const isNamedAs = (reading: PathReading): boolean => {
    const named = surfaceOperationOf(method, lead.routePath ?? path, reading)
    return (
      named !== null &&
      named.method === row.method &&
      named.template === row.template &&
      namesDispatch(named, row.dispatch) &&
      (named.opId === '' || named.opId === row.opId)
    )
  }
  return isNamedAs('source') || isNamedAs('concrete')
}
