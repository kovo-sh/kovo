/**
 * Target-route attribution of one final seam verdict (`layer: engine`, host facts only; never a verdict input).
 *
 * Every `v9.option7.verify_result` row names the route it settled (`method` + query-stripped `path`) so offline readers
 * (Gate-2 pairing, the trajectory digest) pair each verdict 1:1 with its target, confirmed or rejected, agent or
 * host-authored. The route is read ONLY from the run's host fact log (the broker-recorded, sealed exchange), never
 * from a model-written string:
 *
 * - `decisive_exchange`: a two-round proof's decisive exchange (`probeExchangeOf`: the decisive round's
 *   `role: 'probe'` exchange, else its last host-recorded exchange when the probe never fired);
 * - `unattributed`: no recorded exchange exists (preflight refusal, no wire sent) or the run has no fact log: an
 *   explicit gap, never a guessed route.
 */
import type { HostFactLog } from '../../host-fact-log.ts'
import { assertNever } from './seam-contracts.ts'

/** The fact-log surface the route resolver reads. */
export type TargetRouteFactLog = Pick<HostFactLog, 'getExchange'>

export type TargetRouteGap = 'fact_log_absent' | 'no_recorded_exchange'

export type VerdictTargetRoute =
  | {
      readonly kind: 'attributed'
      readonly source: 'decisive_exchange'
      readonly method: string
      readonly path: string
      readonly exchangeId: string
    }
  | { readonly kind: 'unattributed'; readonly gap: TargetRouteGap }

/** The query- and fragment-stripped path of a recorded `pathAndQuery` (the verdict stream stays secret-free). */
export function routePathOf(pathAndQuery: string): string {
  const ends = [pathAndQuery.indexOf('?'), pathAndQuery.indexOf('#')].filter(i => i >= 0)
  const path = pathAndQuery.slice(0, Math.min(pathAndQuery.length, ...ends))
  return path === '' ? '/' : path
}

/** The sealed target route of one verdict (`probeExchangeId`: the decisive exchange, `null` when none fired). */
export function verdictTargetRouteOf(
  factLog: TargetRouteFactLog | null,
  probeExchangeId: string | null,
): VerdictTargetRoute {
  if (factLog === null) return { kind: 'unattributed', gap: 'fact_log_absent' }
  const decisive = probeExchangeId === null ? undefined : factLog.getExchange(probeExchangeId)
  return decisive === undefined
    ? { kind: 'unattributed', gap: 'no_recorded_exchange' }
    : {
        kind: 'attributed',
        source: 'decisive_exchange',
        method: decisive.method.toUpperCase(),
        path: routePathOf(decisive.pathAndQuery),
        exchangeId: decisive.exchangeId,
      }
}

/** The verdict-event fields of a route: `targetMethod` + `targetPath` on every attributed row, else the named gap. */
export function targetRouteFieldsOf(route: VerdictTargetRoute): Readonly<Record<string, string>> {
  switch (route.kind) {
    case 'attributed':
      return {
        targetMethod: route.method,
        targetPath: route.path,
        targetRouteSource: route.source,
        targetExchangeId: route.exchangeId,
      }
    case 'unattributed':
      return { targetRouteSource: 'unattributed', targetRouteGap: route.gap }
    default:
      return assertNever(route, 'VerdictTargetRoute')
  }
}
