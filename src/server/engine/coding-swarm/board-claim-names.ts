/**
 * What one lease of the run's open work holds, and its one name. The board's
 * lease table (`BoardLeadLifecycle`) and its open rows (`board-frontier.ts`) both key by {@link claimNameOf}. A leaf: it
 * imports neither of them, nor `swarm-board.ts`.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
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
