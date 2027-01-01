/**
 * The open board leads that name a verified source line and an operation the app acted on this session (`ActedBasis`):
 * the footer's `served_2xx` rows. A raw read of the board and the surface ledger (Harness Law 3): it ranks, claims and gates nothing, and a claim, an acquittal or a confirmation removes the row with the lead's
 * `open` state.
 */
import type { RunSurfaceSnapshot } from '../../core/coverage/surface-ledger-types.ts'
import { namesDispatch, takesSentDispatch } from '../../core/coverage/operation-identity.ts'
import { signInMountsOf } from '../../core/http/prg-write-redirect.ts'
import {
  parseCanonicalOperationKey,
  splitLeadOperationKey,
  surfaceOperationOf,
} from '../../core/url/lead-operation-key.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import { hasActed } from './acted-basis.ts'
import type { UnprovedOperationRow } from './unproved-operations.ts'

/** One such lead: `op` is the route it names (never a served-id parameter), `origin` the one that answered. */
export interface ServedLeadRow extends UnprovedOperationRow {
  readonly seq: number
}

/** The `open` leads `isAnchored` admits whose route some operation acted on this session (`hasActed`), board order. */
export function servedLeadRowsOf(
  open: readonly BoardLeadRow[],
  isAnchored: (leadSeq: number) => boolean,
  surface: () => Pick<RunSurfaceSnapshot, 'operations' | 'mounts'>,
): ServedLeadRow[] {
  const anchored = open.filter(r => r.lead.route !== null && isAnchored(r.lead.seq))
  if (anchored.length === 0) return []
  const { operations, mounts } = surface()
  const mountsOn = signInMountsOf(mounts)
  const served = operations.flatMap(({ answers, identity }) => {
    const onOrigin = mountsOn(identity.origin)
    const acted = answers.filter(
      a => a.phase === 'live' && hasActed(a, identity.operation, onOrigin),
    )
    return acted.length === 0 ? [] : [{ identity, sent: acted.map(a => a.undeclaredAction) }]
  })
  return anchored.flatMap(({ lead: { seq, origin, route } }) => {
    if (route === null) return []
    const { method, path } = splitLeadOperationKey(route)
    const named = surfaceOperationOf(method, path, 'source')
    const onPath = parseCanonicalOperationKey(route)
    if (named === null || onPath === null) return []
    // A ledger row leaves undeclared pairs out: a lead's page filter still names the bare script's row, and a lead's REST
    // action the row whose acted requests sent that action before anything declared it.
    const hit = served.find(
      ({ identity, sent }) =>
        (namesDispatch(named, identity.operation.dispatch) ||
          sent.some(action => action !== undefined && takesSentDispatch(named, action))) &&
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
