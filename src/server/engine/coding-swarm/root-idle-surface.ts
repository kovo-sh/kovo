/**
 * PULSE10-P0 S1: the raw surface facts `wait_for_workers` appends to its JSON result (append-only tool result: the KV
 * prefix is never rewritten). Signal-dense, complete and never a gate:
 *
 *   - `slots: 'idle'` (a worker slot is free): open obligations (every tier), `unprovedLive2xxOps` verbatim, the unprobed
 *     write routes new since the previous idle result, risk-first (`UnprobedWriteRouteDeltas`), every live-`2xx` GET joined with its unsent write siblings
 *     (spec-less: the live-`2xx` id GETs no write was sent on, `observedReadOnlyIdRoutes`),
 *     the concrete live `2xx` paths, the unprobed ops a live path carries ids for, the received pages' links and forms no
 *     round sent (all as deltas like the write routes),
 *     unprobed route families, 404-only routes and the prove thrash rows (a read row joined with its unsent write
 *     siblings). The flat `unprobedRoutes` list stays in `/kovo-shared/route-coverage.json` (its count and path here);
 *   - `slots: 'busy'` (every slot taken) with a live-`2xx` GET whose write siblings were never sent: those rows only
 *     (discovered siblings and the spec-less `observedReadOnlyIdRoutes`). Nothing to name while busy is `null`;
 *   - `slots: 'solo'` (`max_children` 0 and no worker running): the full idle surface, the Root itself being its worker.
 *
 * Every variant carries `repeatedRejectClasses`: the reject codes more than one prove of the run ended on. The idle /
 * solo variant also names every source directory no module read touched (`untouchedDirs`) and the live kernel prove
 * split (`provesRun { authz, nonAuthz }`), so an untouched directory or an authz-only prove skew stays visible.
 *
 * {@link RootFooterRows} is the same kind of fact for a Root that never waits: the rows its `[host progress]` line names.
 */
import type { LeadPacketReader } from './anchor-packet-attach.ts'
import type { RouteStrataGap, UnprovedLive2xxOp } from './swarm-route-ledger.ts'
import {
  noWriteSiblingRowsOf,
  observedReadOnlyIdRoutesOf,
  unprobedWriteRoutesOf,
  type NoWriteSiblingRow,
  type OpenBoardLead,
  type OracleClassSplit,
  type RejectClassCount,
  type RouteCoverageFacts,
} from './root-finish-telemetry.ts'
import {
  affordanceFactsOf,
  type UnprobedLivePrefixOpGap,
  type UnsentHtmlAffordanceGap,
} from './route-live-frontier.ts'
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

/** One live-frontier row kind of `routeStrataGaps`, as a delta over the Root's current conversation. */
export interface LiveFrontierDelta<K extends LiveFrontierKind> {
  readonly total: number
  /** Rows the previous idle result did not count, complete. */
  readonly added: readonly Omit<LiveFrontierRows[K], 'kind'>[]
}

/** The concrete `2xx` paths of `RouteCoverageFacts.liveRoutes`, as a delta over the Root's current conversation. */
export interface LivePathDelta {
  readonly total: number
  /** Paths the previous idle result did not count, complete. */
  readonly added: readonly string[]
}

interface LiveFrontierRows {
  readonly unprobed_live_prefix_op: UnprobedLivePrefixOpGap
  readonly unsent_html_affordance: UnsentHtmlAffordanceGap
}
type LiveFrontierKind = keyof LiveFrontierRows

/** The facts one frontier row states: it is new to a reader while any of them is. */
const frontierFactsOf = (g: LiveFrontierRows[LiveFrontierKind]): string[] =>
  g.kind === 'unsent_html_affordance' ? affordanceFactsOf(g) : [g.op]

/** Which unprobed write routes, live paths and live-frontier rows the Root's current conversation was already given (one per run). */
export class UnprobedWriteRouteDeltas {
  private delivered: ReadonlySet<string> = new Set()
  private livePaths: ReadonlySet<string> = new Set()
  private readonly frontier = new Map<LiveFrontierKind, ReadonlySet<string>>()

  /** The rows of `routes` new since the previous call; they count as delivered from here on. */
  next(routes: RouteCoverageFacts, file: string | null): UnprobedWriteRouteDelta {
    const rows = unprobedWriteRoutesOf(routes)
    const added = rows.filter(op => !this.delivered.has(op))
    this.delivered = new Set(rows)
    return { total: rows.length, added, file }
  }

  /** The concrete live paths of `routes` new since the previous call; they count as delivered from here on. */
  nextLivePaths(routes: RouteCoverageFacts): LivePathDelta {
    const paths = new Set(routes.liveRoutes.flatMap(r => r.liveExemplar ?? []))
    const added = [...paths].filter(p => !this.livePaths.has(p))
    this.livePaths = paths
    return { total: paths.size, added }
  }

  /** The `kind` rows of `routes` new since the previous call; they count as delivered from here on. */
  nextFrontier<K extends LiveFrontierKind>(
    routes: RouteCoverageFacts,
    kind: K,
  ): LiveFrontierDelta<K> {
    const rows = routes.routeStrataGaps.filter(
      (g): g is LiveFrontierRows[K] & RouteStrataGap => g.kind === kind,
    )
    const before = this.frontier.get(kind)
    this.frontier.set(kind, new Set(rows.flatMap(frontierFactsOf)))
    const added = rows
      .filter(r => frontierFactsOf(r).some(fact => before?.has(fact) !== true))
      .map(({ kind: _kind, ...row }) => row)
    return { total: rows.length, added }
  }

  /** The Root opened a fresh conversation: it holds no earlier result, so the next one names every row again. */
  reset(): void {
    this.delivered = new Set()
    this.livePaths = new Set()
    this.frontier.clear()
  }
}

/** The live inputs of one {@link RootFooterRows} read. */
export interface RootFooterRowsInput {
  /** Every unsettled board lead no running worker follows, board order. */
  readonly unassignedLeads: readonly OpenBoardLead[]
  readonly leadPacket: LeadPacketReader
  readonly routes: RouteCoverageFacts
  readonly counter: (name: string) => void
}

/** `#<seq> <METHOD /path> [<oracle>] (<file:line>)`; an unanchored lead shows its area, an unnamed part is omitted. */
function renderLeadRow(l: OpenBoardLead, leadPacket: LeadPacketReader): string {
  const packet = leadPacket(l.seq, 'footer')
  const at = packet === null ? l.targetArea : `${packet.path}:${packet.line}`
  return [`#${l.seq}`, l.route ?? '', l.oracle === null ? '' : `[${l.oracle}]`, `(${at})`]
    .filter(Boolean)
    .join(' ')
}

const renderWriteSiblingRow = (r: NoWriteSiblingRow): string =>
  `${r.op} liveExemplar=${r.liveExemplar ?? 'none'} unsent=${r.unsentWriteSiblings.join(',')}`

/** ` label=a,b` of page-controlled names: percent-encoded, so none can open a line or a field of its own (`''`: none). */
const renderNames = (label: string, names: readonly string[]): string =>
  names.length === 0 ? '' : ` ${label}=${names.map(encodeURIComponent).join(',')}`

/** A dispatch pair is URL-literal by construction (`dispatchPairsOf`), so it is shown as the query spells it. */
const renderAffordanceRow = (r: UnsentHtmlAffordanceGap): string =>
  `${r.op} via=${r.via} url=${r.url}${renderNames('query', r.queryNames)}${renderNames('fields', r.fields)}` +
  (r.dispatchPairs.length === 0 ? '' : ` dispatch=${r.dispatchPairs.join(',')}`)

/**
 * The rows every Root `[host progress]` line appends below its footer, whichever tool the turn called and however many
 * slots are busy: `new_leads`, `noWriteSiblingOps` and `unsent_html_affordance`, one line per kind that has a row this
 * conversation's footers have not named yet. Complete, never a gate; one tracker per run.
 */
export class RootFooterRows {
  private readonly named = new Set<string>()

  /** The new rows as `\n`-led lines (`''`: none); they count as named from here on. */
  next({ unassignedLeads, leadPacket, routes, counter }: RootFooterRowsInput): string {
    const leads = unassignedLeads.filter(l => this.name(`lead ${l.seq}`))
    // Every sibling is named (no short-circuit), so a row returns only when a sibling unknown so far joins it.
    const siblings = noWriteSiblingRowsOf(routes).filter(
      r => r.unsentWriteSiblings.filter(s => this.name(`sibling ${r.op} ${s}`)).length > 0,
    )
    const affordances = routes.routeStrataGaps
      .filter(g => g.kind === 'unsent_html_affordance')
      .filter(g => affordanceFactsOf(g).filter(f => this.name(`affordance ${f}`)).length > 0)
    const line = (label: string, rows: readonly string[]): string => {
      if (rows.length === 0) return ''
      counter(`root.footer_rows.${label}`)
      // One line per kind: whitespace inside a worker-written oracle or area never breaks it.
      return `\n${label}: ${rows.join('; ').split(/\s+/).join(' ')}`
    }
    return [
      line(
        'new_leads',
        leads.map(l => renderLeadRow(l, leadPacket)),
      ),
      line('noWriteSiblingOps', siblings.map(renderWriteSiblingRow)),
      line('unsent_html_affordance', affordances.map(renderAffordanceRow)),
    ].join('')
  }

  /** The Root opened a fresh conversation: its next footer names every open row again. */
  reset(): void {
    this.named.clear()
  }

  /** Mark `key` named; `true` the first time. */
  private name(key: string): boolean {
    if (this.named.has(key)) return false
    this.named.add(key)
    return true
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
  /** Concrete paths that answered `2xx`, one per route: where the deployment really serves its routes. */
  readonly observedLivePaths: LivePathDelta
  /** Unprobed operations, each with a concrete `2xx` path carrying ids for it. */
  readonly unprobedLivePrefixOps: LiveFrontierDelta<'unprobed_live_prefix_op'>
  /** Same-origin links and forms received pages showed that no round sent, one row per operation. */
  readonly unsentHtmlAffordances: LiveFrontierDelta<'unsent_html_affordance'>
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
    observedLivePaths: i.writeRouteDeltas.nextLivePaths(routes),
    unprobedLivePrefixOps: i.writeRouteDeltas.nextFrontier(routes, 'unprobed_live_prefix_op'),
    unsentHtmlAffordances: i.writeRouteDeltas.nextFrontier(routes, 'unsent_html_affordance'),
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
