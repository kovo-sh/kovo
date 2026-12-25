/**
 * The route ledger's live-frontier facts (`RouteStrataGap` rows; raw host facts, complete, never a gate or a filter):
 *
 *   - `unprobed_live_prefix_op`: an unprobed operation whose leading id-bearing shape a live `2xx` route already
 *     instantiated, with that route's concrete path (its ids are sendable);
 *   - `unsent_html_affordance`: a same-origin link or form submission a received page showed that no round sent and
 *     no browser visit fetched, one row per operation (links differing only in ids or query values are one row; any form
 *     makes the row `via: 'form'` with every form's `fields`). It never enters `unprobedRoutes`.
 *
 * `liveRoutesOf` lists the live routes themselves, so the deployment's real base path is read off concrete paths.
 */
import type { BrowserFetch, HtmlAffordance } from './html-affordance-indexer.ts'
import type { LiveRoute } from './root-route-probe-coverage.ts'
import { operationShapeKeyOf, transportOf } from './route-ledger-operation.ts'
import { routeShapeKeyOf } from './route-mount-prefix.ts'
import { opShapeOf } from './route-write-siblings.ts'

/** One unprobed operation and a concrete live path that carries ids for it. */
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
  /** `form` once any form targets the operation, whatever link was shown first. */
  readonly via: HtmlAffordance['kind']
  /** The first concrete target seen (origin + path), the first form's once `via` is `form`. */
  readonly url: string
  /** Every query name any affordance of this operation carried, first-seen order. */
  readonly queryNames: readonly string[]
  /** Every control name any form of this operation submits, first-seen order (`[]`: links only, or a field-less form). */
  readonly fields: readonly string[]
  /** Every script-entry action (`name=token`) an affordance of this `GET` names, first-seen order. */
  readonly dispatchPairs: readonly string[]
}

/** What a reader of one affordance row was told: a row whose form, field or action is new since is a new fact. */
export const affordanceFactsOf = (g: Omit<UnsentHtmlAffordanceGap, 'kind'>): string[] => [
  JSON.stringify([g.op, g.via]),
  ...g.fields.map(f => JSON.stringify([g.op, 'field', f])),
  ...g.dispatchPairs.map(p => JSON.stringify([g.op, 'dispatch', p])),
]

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

/** Every route the wire answered `2xx` / `3xx`, ledger order: its live statuses and first concrete `2xx` path. */
export const liveRoutesOf = (
  routes: ReadonlyMap<
    string,
    {
      readonly liveExemplar: string | null
      readonly sightings: ReadonlyMap<string, { readonly status: number }>
    }
  >,
): LiveRoute[] =>
  [...routes].flatMap(([op, { liveExemplar, sightings }]) => {
    const live = [...sightings.values()].map(s => s.status).filter(s => s >= 200 && s < 400)
    return live.length === 0 ? [] : [{ op, statuses: [...new Set(live)], liveExemplar }]
  })

function unprobedLivePrefixOpsOf(
  unprobedRoutes: readonly string[],
  routes: ReadonlyMap<string, { readonly liveExemplar: string | null }>,
): UnprobedLivePrefixOpGap[] {
  const exemplarByRun = new Map<string, string>()
  for (const [op, { liveExemplar }] of routes) {
    if (liveExemplar === null || !liveExemplar.startsWith('/')) continue
    for (const run of idRunsOf(op))
      if (!exemplarByRun.has(run)) exemplarByRun.set(run, liveExemplar)
  }
  return unprobedRoutes.flatMap(op => {
    const run = idRunsOf(op).find(r => exemplarByRun.has(r))
    const liveExemplar = run === undefined ? undefined : exemplarByRun.get(run)
    return liveExemplar === undefined ? [] : [{ kind: 'unprobed_live_prefix_op', op, liveExemplar }]
  })
}

/** One `GET` as a browser fetches it: two script-entry actions of one operation are two fetches. */
const fetchKeyOf = (f: BrowserFetch): string =>
  JSON.stringify([operationShapeKeyOf(`${f.method} ${f.pathTemplate}`), ...f.dispatchPairs])

function unsentHtmlAffordancesOf(
  affordances: Iterable<HtmlAffordance>,
  sentOps: Iterable<string>,
  browserFetched: Iterable<BrowserFetch>,
): UnsentHtmlAffordanceGap[] {
  // An answered operation covers itself and its bare transport, as in `unprobedRoutes`.
  const sent = new Set([...sentOps].flatMap(op => [operationShapeKeyOf(op), routeShapeKeyOf(op)]))
  const fetched = new Set([...browserFetched].map(fetchKeyOf))
  const rows = new Map<string, UnsentHtmlAffordanceGap>()
  for (const a of affordances) {
    const op = `${a.method} ${a.pathTemplate}`
    const key = operationShapeKeyOf(op)
    if (sent.has(key)) continue
    if (fetched.has(fetchKeyOf(a))) continue // only a `GET` is ever fetched
    const row = rows.get(key)
    const upgraded = row?.via === 'link' && a.kind === 'form'
    rows.set(key, {
      kind: 'unsent_html_affordance',
      op: row?.op ?? op,
      via: row === undefined || upgraded ? a.kind : row.via,
      url: row === undefined || upgraded ? a.url : row.url,
      queryNames: [...new Set([...(row?.queryNames ?? []), ...a.queryNames])],
      fields: [...new Set([...(row?.fields ?? []), ...(a.kind === 'form' ? a.fields : [])])],
      dispatchPairs: [...new Set([...(row?.dispatchPairs ?? []), ...a.dispatchPairs])],
    })
  }
  return [...rows.values()]
}

/** Both live-frontier row kinds: `unprobedRoutes` order, then first-shown order. */
export const liveFrontierGapsOf = (
  unprobedRoutes: readonly string[],
  routes: ReadonlyMap<string, { readonly liveExemplar: string | null }>,
  html: {
    shown(): Iterable<HtmlAffordance>
    browserFetched(): Iterable<BrowserFetch>
  },
): (UnprobedLivePrefixOpGap | UnsentHtmlAffordanceGap)[] => [
  ...unprobedLivePrefixOpsOf(unprobedRoutes, routes),
  ...unsentHtmlAffordancesOf(html.shown(), routes.keys(), html.browserFetched()),
]
