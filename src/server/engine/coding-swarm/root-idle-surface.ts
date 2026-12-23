/**
 * PULSE10-P0 S1: the raw surface facts `wait_for_workers` appends to its JSON result (append-only tool result: the KV
 * prefix is never rewritten). Signal-dense, complete and never a gate:
 *
 *   - `slots: 'idle'` (a worker slot is free): open tier-0 obligations, `unprovedLive2xxOps` verbatim, the unprobed
 *     write routes risk-first (`unprobedWriteRoutesOf`), every live-`2xx` GET joined with its unsent write siblings
 *     (spec-less: the live-`2xx` id GETs no write was sent on, `observedReadOnlyIdRoutes`),
 *     unprobed route families, 404-only routes and the prove thrash rows (a read row joined with its unsent write
 *     siblings). The flat `unprobedRoutes` list stays in `/kovo-shared/route-coverage.json` (its count and path here);
 *   - `slots: 'busy'` (every slot taken) with a live-`2xx` GET whose write siblings were never sent: those rows only
 *     (discovered siblings and the spec-less `observedReadOnlyIdRoutes`). Nothing to name while busy is `null`.
 */
import type { UnprovedLive2xxOp } from './swarm-route-ledger.ts'
import {
  noWriteSiblingRowsOf,
  observedReadOnlyIdRoutesOf,
  unprobedWriteRoutesOf,
  type NoWriteSiblingRow,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import type { NotFoundOnlyRoute, ThrashRoute } from './root-route-probe-coverage.ts'
import { isStateChangingOp, templateOf, unsentWriteSiblingsOf } from './route-write-siblings.ts'

/** One prove thrash row; a read row carries the discovered write siblings on its shape no round sent. */
export interface ThrashSiblingRow extends ThrashRoute {
  readonly unsentWriteSiblings: readonly string[]
}

/** The surface while `active_children < max_children`. */
export interface RootIdleSlotSurface {
  readonly slots: 'idle'
  readonly idleWorkerSlots: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly remainingWallSec: number | null
  readonly tier0Open: readonly string[]
  /**
   * Operations an anonymous or >= 2 strata `2xx` answered, or one stratum's `2xx` on a state-changing id-bearing op
   * (a live write / delete foothold), that no settled prove named (`unproved_2xx_ops`).
   */
  readonly unprovedLive2xxOps: readonly UnprovedLive2xxOp[]
  /** Unprobed state-changing `METHOD /template` rows, risk-first (`unprobedWriteRoutesOf`), complete. */
  readonly unprobedWriteRoutes: readonly string[]
  /** Live-`2xx` GETs and their discovered-but-unsent write siblings, one per method. */
  readonly noWriteSiblingOps: readonly NoWriteSiblingRow[]
  /** No discovered write route (spec-less): live-`2xx` id GETs no state-changing method was sent on. */
  readonly observedReadOnlyIdRoutes: readonly string[]
  readonly unprobedRouteFamilies: readonly string[]
  /** `unprobedRoutes` rows; the full list is in `routeCoverageFile`. */
  readonly unprobedRouteCount: number
  /** Path the latest `route-coverage.json` spill is read at (`null`: none written yet). */
  readonly routeCoverageFile: string | null
  readonly notFoundOnlyRoutes: readonly NotFoundOnlyRoute[]
  readonly thrashRoutes: readonly ThrashSiblingRow[]
}

/** The surface while every worker slot is busy: live-`2xx` GETs with unsent write siblings only. */
export interface RootBusySlotSurface {
  readonly slots: 'busy'
  readonly noWriteSiblingOps: readonly NoWriteSiblingRow[]
  /** No discovered write route (spec-less): live-`2xx` id GETs still owed an update or a delete send. */
  readonly observedReadOnlyIdRoutes: readonly string[]
}

export type RootIdleSurfaceFacts = RootIdleSlotSurface | RootBusySlotSurface

/** The orchestrator's live inputs to one surface read. */
export interface RootIdleSurfaceInput {
  readonly idleWorkerSlots: number
  readonly remainingWallSec: number | null
  readonly tier0Open: () => readonly string[]
  readonly unprobedRouteFamilies: () => readonly string[]
  readonly routes: RouteCoverageFacts
  readonly routeCoverageFile: string | null
}

/** The `wait_for_workers` surface facts (`null`: every slot busy and no live write sibling unsent). */
export function rootIdleSurfaceOf(i: RootIdleSurfaceInput): RootIdleSurfaceFacts | null {
  const { routes } = i
  const noWriteSiblingOps = noWriteSiblingRowsOf(routes)
  const observedReadOnlyIdRoutes = observedReadOnlyIdRoutesOf(routes)
  if (i.idleWorkerSlots <= 0)
    return noWriteSiblingOps.length + observedReadOnlyIdRoutes.length === 0
      ? null
      : { slots: 'busy', noWriteSiblingOps, observedReadOnlyIdRoutes }
  return {
    slots: 'idle',
    idleWorkerSlots: i.idleWorkerSlots,
    remainingWallSec: i.remainingWallSec,
    tier0Open: i.tier0Open(),
    unprovedLive2xxOps: routes.unprovedLive2xxOps,
    unprobedWriteRoutes: unprobedWriteRoutesOf(routes),
    noWriteSiblingOps,
    observedReadOnlyIdRoutes,
    unprobedRouteFamilies: i.unprobedRouteFamilies(),
    unprobedRouteCount: routes.unprobedRoutes.length,
    routeCoverageFile: i.routeCoverageFile,
    notFoundOnlyRoutes: routes.notFoundOnlyRoutes,
    thrashRoutes: routes.thrashRoutes.map(t => ({
      ...t,
      unsentWriteSiblings: isStateChangingOp(t.op)
        ? []
        : unsentWriteSiblingsOf(templateOf(t.op), routes.unprobedRoutes),
    })),
  }
}
