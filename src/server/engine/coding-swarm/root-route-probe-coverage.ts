/**
 * PULSE2B3-P0 S3: the Root's raw `(route x persona-stratum)` probe-coverage facts (Harness Law 3: raw host facts, no
 * gate, no cap, no coaching). The complete, unclipped lists the Root reads on its per-turn footer (counts), on every
 * idle `wait_for_workers` result and in `/kovo-shared/route-coverage.json`:
 *
 *   - `unprobedRoutes`: `METHOD /template`s the run discovered on the wire (the browser `wire-index.jsonl`) that no
 *     explore round sent and no prove named (`SwarmRouteLedger.probeCoverage`);
 *   - `notFoundOnlyRoutes`: explored `METHOD /template`s whose every sighting answered HTTP 404, with the persona
 *     strata that sent them (`SwarmRouteLedger.probeCoverage`);
 *   - `liveRoutes`: every explored `METHOD /template` answered `2xx` / `3xx`, with its first concrete `2xx` path;
 *   - `thrashRoutes`: prove operations (`METHOD /template oracle`) the kernel judged non-confirmed more than once
 *     (`kernel_open` / `not_applicable`, never a round it did not judge) and never confirmed, most attempts first (`ProveThrashTally`).
 */
import type { ProveDisposition } from './prove-rejection-disposition.ts'
import { assertNever } from './seam-contracts.ts'
import type { DiscoveredRouteOrigin } from './swarm-route-ledger-types.ts'

/** One explored route whose every sighting so far answered `404`, and the boundary strata that sent it. */
export interface NotFoundOnlyRoute {
  readonly op: string
  readonly strata: readonly string[]
}

/** One prove operation's kernel-judged non-confirmed attempts (never confirmed so far). */
export interface ThrashRoute {
  readonly op: string
  readonly nonConfirming: number
}

/** One explored route the wire answered `2xx` / `3xx`. */
export interface LiveRoute {
  readonly op: string
  /** Its distinct `2xx` / `3xx` statuses, first-seen order. */
  readonly statuses: readonly number[]
  /** The first concrete path that answered `2xx` (`null`: none recorded, or a host-owned value was scrubbed from it). */
  readonly liveExemplar: string | null
}

/** `unprobedRoutes` split by the origin that named each row (an origin with none is absent). */
export type UnprobedRoutesByOrigin = {
  readonly [K in DiscoveredRouteOrigin]?: readonly string[]
}

/** The route ledger's probe-coverage queries (complete, every route spelled as it was discovered or sent). */
export interface RouteLedgerProbeCoverage {
  /** Discovery order; a route the wire only answered `404` stays listed. */
  readonly unprobedRoutes: readonly string[]
  readonly notFoundOnlyRoutes: readonly NotFoundOnlyRoute[]
  readonly unprobedRoutesByOrigin: UnprobedRoutesByOrigin
  readonly liveRoutes: readonly LiveRoute[]
}

/** Every raw probe-coverage list the Root reads (ledger queries + the prove thrash tally). */
export interface RouteProbeCoverage extends RouteLedgerProbeCoverage {
  readonly thrashRoutes: readonly ThrashRoute[]
}

/** Run-scoped tally of kernel-judged, non-confirmed proves per operation (fed by every non-dry-run `runProofScript`). */
export class ProveThrashTally {
  private readonly nonConfirming = new Map<string, number>()
  private readonly confirmed = new Set<string>()

  settle(d: ProveDisposition): void {
    if (d.operationKey === null) return
    switch (d.kind) {
      case 'confirmed':
        this.confirmed.add(d.operationKey)
        return
      case 'not_applicable':
      case 'kernel_open':
        this.nonConfirming.set(d.operationKey, (this.nonConfirming.get(d.operationKey) ?? 0) + 1)
        return
      case 'no_round':
      case 'host_unarmed':
      case 'transient':
        return
      default:
        assertNever(d.kind, 'ProveDispositionKind')
    }
  }

  /** Operations judged non-confirmed more than once and never confirmed: most attempts first, ties in op order. */
  routes(): ThrashRoute[] {
    return [...this.nonConfirming]
      .filter(([op, n]) => n > 1 && !this.confirmed.has(op))
      .map(([op, nonConfirming]) => ({ op, nonConfirming }))
      .sort((a, b) => b.nonConfirming - a.nonConfirming || (a.op < b.op ? -1 : a.op > b.op ? 1 : 0))
  }
}

/** `N(METHOD /template oracle)`: the footer's highest-thrash operation (`null`: none repeated). */
export const renderTopThrash = (routes: readonly ThrashRoute[]): string | null => {
  const top = routes[0]
  return top === undefined ? null : `${top.nonConfirming}(${top.op})`
}
