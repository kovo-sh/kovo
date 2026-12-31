/**
 * The open board leads that name a verified source line and an operation the wire answered `2xx`, or a write it answered by
 * Post/Redirect/Get, this session: the footer's `served_2xx` rows. A raw read of the board and the surface ledger (Harness
 * Law 3): it ranks, claims and gates nothing, and a claim, an acquittal or a confirmation removes the row with the lead's
 * `open` state.
 */
import type { SurfaceOperationRecord } from '../../core/coverage/surface-ledger-types.ts'
import { namesDispatch, takesSentDispatch } from '../../core/coverage/operation-identity.ts'
import {
  parseCanonicalOperationKey,
  splitLeadOperationKey,
  surfaceOperationOf,
} from '../../core/url/lead-operation-key.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import {
  isAttestedPrgWrite,
  servedPersonasOf,
  type UnprovedOperationRow,
} from './unproved-operations.ts'

/** One such lead: `op` is the route it names (never a served-id parameter), `origin` the one that answered. */
export interface ServedLeadRow extends UnprovedOperationRow {
  readonly seq: number
}

/** Whether this session saw the operation serve a request or carry out a write. */
const hasActed = ({ answers, identity }: SurfaceOperationRecord): boolean =>
  servedPersonasOf(answers).length > 0 ||
  answers.some(a => a.phase === 'live' && isAttestedPrgWrite(a, identity.operation))

/** The `open` leads `isAnchored` admits whose route some operation acted on ({@link hasActed}), board order. */
export function servedLeadRowsOf(
  open: readonly BoardLeadRow[],
  isAnchored: (leadSeq: number) => boolean,
  operations: () => readonly SurfaceOperationRecord[],
): ServedLeadRow[] {
  const anchored = open.filter(r => r.lead.route !== null && isAnchored(r.lead.seq))
  if (anchored.length === 0) return []
  const served = operations().filter(hasActed)
  return anchored.flatMap(({ lead: { seq, origin, route } }) => {
    if (route === null) return []
    const { method, path } = splitLeadOperationKey(route)
    const named = surfaceOperationOf(method, path, 'source')
    const onPath = parseCanonicalOperationKey(route)
    if (named === null || onPath === null) return []
    // A ledger row leaves undeclared pairs out: a lead's page filter still names the bare script's row, and a lead's REST
    // action the row whose `2xx` requests sent that action before anything declared it.
    const hit = served.find(
      ({ identity, undeclared2xxActions }) =>
        (namesDispatch(named, identity.operation.dispatch) ||
          undeclared2xxActions.some(sent => takesSentDispatch(named, sent))) &&
        operationMatchesLeadRoute(
          { origin, route: onPath },
          { origin: identity.origin, operationKey: identity.operation.key },
        ),
    )
    return hit === undefined
      ? []
      : [{ seq, op: route, origin: hit.identity.origin, wireObservedServedIdParams: [] }]
  })
}
