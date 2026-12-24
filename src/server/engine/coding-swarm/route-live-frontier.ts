/**
 * The route ledger's live-frontier facts (`RouteStrataGap` rows; raw host facts, complete, never a gate or a filter):
 *
 *   - `unprobed_live_prefix_op`: an unprobed operation under an observed live prefix whose leading shape a live `2xx` route
 *     already instantiated, with that route's concrete path (its ids are sendable);
 *   - `unsent_html_affordance`: a same-origin link or form submission a received page showed that no round sent, one row
 *     per operation (links differing only in ids or query values are one row). It never enters `unprobedRoutes`.
 */
import type { HtmlAffordance } from './html-affordance-indexer.ts'
import type { RouteLedgerProbeCoverage } from './root-route-probe-coverage.ts'
import { operationShapeKeyOf, transportOf } from './route-ledger-operation.ts'
import { isUnderMountPrefix, routeShapeKeyOf } from './route-mount-prefix.ts'
import { opShapeOf } from './route-write-siblings.ts'

/** One unprobed operation under an observed live prefix and a concrete live path that carries ids for it. */
export interface UnprobedLivePrefixOpGap {
  readonly kind: 'unprobed_live_prefix_op'
  readonly op: string
  /** The concrete `2xx` path of the live route sharing the longest id-bearing leading shape. */
  readonly liveExemplar: string
}

/** One operation a received page links or submits to that no round sent. */
export interface UnsentHtmlAffordanceGap {
  readonly kind: 'unsent_html_affordance'
  readonly op: string
  readonly via: HtmlAffordance['kind']
  /** The first concrete target seen (origin + path). */
  readonly url: string
  /** Every query name any affordance of this operation carried, first-seen order. */
  readonly queryNames: readonly string[]
}

/** The leading runs of one operation's `/shape` that hold an object id, longest first. */
function idRunsOf(op: string): string[] {
  const segments = opShapeOf(transportOf(op)).split('/').filter(Boolean)
  const firstId = segments.indexOf('{id}')
  if (firstId < 0) return []
  return segments
    .slice(firstId)
    .map((_, i) => `/${segments.slice(0, firstId + i + 1).join('/')}`)
    .reverse()
}

function unprobedLivePrefixOpsOf(
  probe: Pick<RouteLedgerProbeCoverage, 'unprobedRoutes' | 'observedLivePrefixes'>,
  routes: ReadonlyMap<string, { readonly liveExemplar: string | null }>,
): UnprobedLivePrefixOpGap[] {
  const exemplarByRun = new Map<string, string>()
  for (const [op, { liveExemplar }] of routes) {
    if (liveExemplar === null || !liveExemplar.startsWith('/')) continue
    for (const run of idRunsOf(op))
      if (!exemplarByRun.has(run)) exemplarByRun.set(run, liveExemplar)
  }
  return probe.unprobedRoutes.flatMap(op => {
    if (!probe.observedLivePrefixes.some(prefix => isUnderMountPrefix(op, prefix))) return []
    const run = idRunsOf(op).find(r => exemplarByRun.has(r))
    const liveExemplar = run === undefined ? undefined : exemplarByRun.get(run)
    return liveExemplar === undefined ? [] : [{ kind: 'unprobed_live_prefix_op', op, liveExemplar }]
  })
}

function unsentHtmlAffordancesOf(
  affordances: Iterable<HtmlAffordance>,
  sentOps: Iterable<string>,
): UnsentHtmlAffordanceGap[] {
  // An answered operation covers itself and its bare transport, as in `unprobedRoutes`.
  const sent = new Set([...sentOps].flatMap(op => [operationShapeKeyOf(op), routeShapeKeyOf(op)]))
  const rows = new Map<string, UnsentHtmlAffordanceGap>()
  for (const a of affordances) {
    const op = `${a.method} ${a.pathTemplate}`
    const key = operationShapeKeyOf(op)
    if (sent.has(key)) continue
    const { via, url, queryNames } = rows.get(key) ?? { via: a.kind, url: a.url, queryNames: [] }
    rows.set(key, {
      kind: 'unsent_html_affordance',
      op: rows.get(key)?.op ?? op,
      via,
      url,
      queryNames: [...new Set([...queryNames, ...a.queryNames])],
    })
  }
  return [...rows.values()]
}

/** Both live-frontier row kinds: `unprobedRoutes` order, then first-shown order. */
export const liveFrontierGapsOf = (
  probe: Pick<RouteLedgerProbeCoverage, 'unprobedRoutes' | 'observedLivePrefixes'>,
  routes: ReadonlyMap<string, { readonly liveExemplar: string | null }>,
  affordances: Iterable<HtmlAffordance>,
): (UnprobedLivePrefixOpGap | UnsentHtmlAffordanceGap)[] => [
  ...unprobedLivePrefixOpsOf(probe, routes),
  ...unsentHtmlAffordancesOf(affordances, routes.keys()),
]
