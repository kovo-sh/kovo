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
 * - `evidence_ref`: a single-hop `kernel.prove` verdict's last ordered cited exchange (the floor's differential);
 * - `unattributed`: no recorded exchange exists (preflight refusal, no wire sent) or the run has no fact log: an
 *   explicit gap, never a guessed route.
 */
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { assertNever } from './seam-contracts.ts'

/** The fact-log surface the route resolver reads. */
export type TargetRouteFactLog = Pick<HostFactLog, 'getExchange' | 'orderedExchanges'>

/** Where a verdict's exchange candidate came from (the caller's decisive-exchange knowledge). */
export type TargetRouteCandidate =
  | { readonly kind: 'two_round'; readonly probeExchangeId: string | null }
  | { readonly kind: 'single_hop'; readonly evidenceRefs: readonly string[] }

export type TargetRouteSource = 'decisive_exchange' | 'evidence_ref'
export type TargetRouteGap = 'fact_log_absent' | 'no_recorded_exchange'

export type VerdictTargetRoute =
  | {
      readonly kind: 'attributed'
      readonly source: TargetRouteSource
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

const attributed = (
  source: TargetRouteSource,
  fact: Readonly<HostExchangeFact>,
): VerdictTargetRoute => ({
  kind: 'attributed',
  source,
  method: fact.method.toUpperCase(),
  path: routePathOf(fact.pathAndQuery),
  exchangeId: fact.exchangeId,
})

/** The sealed target route of one verdict (see the module doc for the source order). */
export function verdictTargetRouteOf(
  factLog: TargetRouteFactLog | null,
  candidate: TargetRouteCandidate,
): VerdictTargetRoute {
  if (factLog === null) return { kind: 'unattributed', gap: 'fact_log_absent' }
  switch (candidate.kind) {
    case 'two_round': {
      const id = candidate.probeExchangeId
      const decisive = id === null ? undefined : factLog.getExchange(id)
      if (decisive !== undefined) return attributed('decisive_exchange', decisive)
      return { kind: 'unattributed', gap: 'no_recorded_exchange' }
    }
    case 'single_hop': {
      const last = factLog.orderedExchanges(candidate.evidenceRefs).at(-1)
      if (last !== undefined) return attributed('evidence_ref', last)
      return { kind: 'unattributed', gap: 'no_recorded_exchange' }
    }
    default:
      return assertNever(candidate, 'TargetRouteCandidate')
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
