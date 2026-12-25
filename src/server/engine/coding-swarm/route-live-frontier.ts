/**
 * The route ledger's live-frontier facts (`RouteStrataGap` rows; raw host facts, complete, never a gate or a filter):
 * `unprobed_live_prefix_op` is an unprobed operation whose leading id-bearing shape a live `2xx` route already
 * instantiated, with that route's concrete path (its ids are sendable).
 *
 * `liveRoutesOf` lists the live routes themselves, so the deployment's real base path is read off concrete paths.
 */
import type { LiveRoute } from './root-route-probe-coverage.ts'
import { transportOf } from './route-ledger-operation.ts'
import { opShapeOf } from './route-write-siblings.ts'

/** One unprobed operation and a concrete live path that carries ids for it. */
export interface UnprobedLivePrefixOpGap {
  readonly kind: 'unprobed_live_prefix_op'
  readonly op: string
  /** The concrete `2xx` path of the live route sharing the longest id-bearing leading shape. */
  readonly liveExemplar: string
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

/** The unprobed operations a live path carries ids for, `unprobedRoutes` order. */
export function unprobedLivePrefixOpsOf(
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
