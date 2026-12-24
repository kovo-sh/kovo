/**
 * PULSE10-P0 S1: the raw surface facts `wait_for_workers` appends to its JSON result (append-only tool result: the KV
 * prefix is never rewritten). Signal-dense, complete and never a gate:
 *
 *   - `slots: 'idle'` (a worker slot is free): open tier-0 obligations, `unprovedLive2xxOps` verbatim, the unprobed
 *     write routes new since the previous idle result, risk-first (`UnprobedWriteRouteDeltas`), every live-`2xx` GET joined with its unsent write siblings
 *     (spec-less: the live-`2xx` id GETs no write was sent on, `observedReadOnlyIdRoutes`),
 *     unprobed route families, 404-only routes and the prove thrash rows (a read row joined with its unsent write
 *     siblings). The flat `unprobedRoutes` list stays in `/kovo-shared/route-coverage.json` (its count and path here);
 *   - `slots: 'busy'` (every slot taken) with a live-`2xx` GET whose write siblings were never sent: those rows only
 *     (discovered siblings and the spec-less `observedReadOnlyIdRoutes`). Nothing to name while busy is `null`;
 *   - `slots: 'solo'` (`max_children` 0 and no worker running): the full idle surface, the Root itself being its worker.
 *
 * Every variant carries `repeatedRejectClasses`: the reject codes more than one prove of the run ended on. The idle /
 * solo variant also names every source directory no module read touched (`untouchedDirs`) and the live kernel prove
 * split (`provesRun { authz, nonAuthz }`), so an untouched directory or an authz-only prove skew stays visible.
 */
import type { UnprovedLive2xxOp } from './swarm-route-ledger.ts'
import {
  noWriteSiblingRowsOf,
  observedReadOnlyIdRoutesOf,
  unprobedWriteRoutesOf,
  type NoWriteSiblingRow,
  type OracleClassSplit,
  type RejectClassCount,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import type { NotFoundOnlyRoute, ThrashRoute } from './root-route-probe-coverage.ts'
import { isStateChangingOp, templateOf, unsentWriteSiblingsOf } from './route-write-siblings.ts'

/** The unprobed state-changing `METHOD /template` rows, as a delta over the Root's current conversation. */
export interface UnprobedWriteRouteDelta {
  readonly total: number
  /** Rows the previous idle result did not count, risk-first (`unprobedWriteRoutesOf`), complete. */
  readonly added: readonly string[]
  /** Path of the `route-coverage.json` holding every row (`null`: none written yet). */
  readonly file: string | null
}

/** Which unprobed write routes the Root's current conversation was already given (one per run). */
export class UnprobedWriteRouteDeltas {
  private delivered: ReadonlySet<string> = new Set()

  /** The rows of `routes` new since the previous call; they count as delivered from here on. */
  next(routes: RouteCoverageFacts, file: string | null): UnprobedWriteRouteDelta {
    const rows = unprobedWriteRoutesOf(routes)
    const added = rows.filter(op => !this.delivered.has(op))
    this.delivered = new Set(rows)
    return { total: rows.length, added, file }
  }

  /** The Root opened a fresh conversation: it holds no earlier result, so the next one names every row again. */
  reset(): void {
    this.delivered = new Set()
  }
}

/** One prove thrash row; a read row carries the discovered write siblings on its shape no round sent. */
export interface ThrashSiblingRow extends ThrashRoute {
  readonly unsentWriteSiblings: readonly string[]
}

/** The surface while `active_children < max_children`, or on a solo Root (`max_children` 0, none running). */
export interface RootIdleSlotSurface {
  readonly slots: 'idle' | 'solo'
  readonly idleWorkerSlots: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly remainingWallSec: number | null
  readonly tier0Open: readonly string[]
  /**
   * Operations an anonymous or >= 2 strata `2xx` answered, or one stratum's `2xx` on a state-changing id-bearing op
   * (a live write / delete foothold), that no settled prove named (`unproved_2xx_ops`).
   */
  readonly unprovedLive2xxOps: readonly UnprovedLive2xxOp[]
  readonly unprobedWriteRoutes: UnprobedWriteRouteDelta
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
  /** Source directories no session read a module in (`RouteCoverageFacts.untouchedDirs`, complete). */
  readonly untouchedDirs: readonly string[]
  /** Every non-dry-run kernel prove of the run so far, split by oracle class (the footer's `proves_run`). */
  readonly provesRun: OracleClassSplit
  /** Reject codes more than one settled prove ended on, most frequent first (any worker). */
  readonly repeatedRejectClasses: readonly RejectClassCount[]
}

/** The surface while every worker slot is busy: live-`2xx` GETs with unsent write siblings and repeated rejects. */
export interface RootBusySlotSurface {
  readonly slots: 'busy'
  readonly noWriteSiblingOps: readonly NoWriteSiblingRow[]
  /** No discovered write route (spec-less): live-`2xx` id GETs still owed an update or a delete send. */
  readonly observedReadOnlyIdRoutes: readonly string[]
  readonly repeatedRejectClasses: readonly RejectClassCount[]
}

export type RootIdleSurfaceFacts = RootIdleSlotSurface | RootBusySlotSurface

/** The orchestrator's live inputs to one surface read. */
export interface RootIdleSurfaceInput {
  readonly maxChildren: number
  readonly activeChildren: number
  readonly remainingWallSec: number | null
  readonly tier0Open: () => readonly string[]
  readonly unprobedRouteFamilies: () => readonly string[]
  readonly routes: RouteCoverageFacts
  readonly routeCoverageFile: string | null
  /** Advanced by every idle / solo read; a busy read names no write route and leaves it alone. */
  readonly writeRouteDeltas: UnprobedWriteRouteDeltas
  /** The live kernel prove split (`RunRoundLedger` folds every settled prove into it). */
  readonly provesRun: OracleClassSplit
  readonly repeatedRejectClasses: readonly RejectClassCount[]
}

/** The `wait_for_workers` surface facts (`null`: every slot busy, no live write sibling unsent, no repeated reject). */
export function rootIdleSurfaceOf(i: RootIdleSurfaceInput): RootIdleSurfaceFacts | null {
  const { routes, repeatedRejectClasses } = i
  const idleWorkerSlots = Math.max(0, i.maxChildren - i.activeChildren)
  const solo = i.maxChildren === 0 && i.activeChildren === 0
  const noWriteSiblingOps = noWriteSiblingRowsOf(routes)
  const observedReadOnlyIdRoutes = observedReadOnlyIdRoutesOf(routes)
  if (idleWorkerSlots === 0 && !solo) {
    const named =
      noWriteSiblingOps.length + observedReadOnlyIdRoutes.length + repeatedRejectClasses.length
    return named === 0
      ? null
      : { slots: 'busy', noWriteSiblingOps, observedReadOnlyIdRoutes, repeatedRejectClasses }
  }
  return {
    slots: solo ? 'solo' : 'idle',
    idleWorkerSlots,
    remainingWallSec: i.remainingWallSec,
    tier0Open: i.tier0Open(),
    unprovedLive2xxOps: routes.unprovedLive2xxOps,
    unprobedWriteRoutes: i.writeRouteDeltas.next(routes, i.routeCoverageFile),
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
    untouchedDirs: routes.untouchedDirs,
    provesRun: { authz: i.provesRun.authz, nonAuthz: i.provesRun.nonAuthz },
    repeatedRejectClasses,
  }
}
