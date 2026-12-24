/**
 * PULSE2B3-P0 S3: the Root's raw `(route x persona-stratum)` probe-coverage facts (Harness Law 3: raw host facts, no
 * gate, no cap, no coaching). Three complete, unclipped lists the Root reads on its per-turn footer (counts), on every
 * idle `wait_for_workers` result and in `/kovo-shared/route-coverage.json`:
 *
 *   - `unprobedRoutes`: `METHOD /template`s the run discovered on the wire (the browser `wire-index.jsonl`) that no
 *     explore round sent and no prove named (`SwarmRouteLedger.probeCoverage`);
 *   - `notFoundOnlyRoutes`: explored `METHOD /template`s whose every sighting answered HTTP 404, with the persona
 *     strata that sent them (`SwarmRouteLedger.probeCoverage`), plus the observed live base prefix and every
 *     `404`-only route that omits it (`observedLivePrefixCoverageOf`);
 *   - `thrashRoutes`: kernel prove operations (`METHOD /template oracle`) settled non-confirmed more than once and never
 *     confirmed, most attempts first (`ProveThrashTally`).
 */
import type { ProveDisposition } from './prove-rejection-disposition.ts'
import type { UnprefixedNotFoundRoute } from './route-mount-prefix.ts'
import { assertNever } from './seam-contracts.ts'

/** One explored route whose every sighting so far answered `404`, and the boundary strata that sent it. */
export interface NotFoundOnlyRoute {
  readonly op: string
  readonly strata: readonly string[]
}

/** One prove operation's non-confirmed settled attempts (never confirmed so far). */
export interface ThrashRoute {
  readonly op: string
  readonly nonConfirming: number
}

/** The route ledger's two probe-coverage queries (complete). */
export interface RouteLedgerProbeCoverage {
  /** Under the observed live prefix first, unprefixed `404`-only routes last (`observedLivePrefixCoverageOf`). */
  readonly unprobedRoutes: readonly string[]
  readonly notFoundOnlyRoutes: readonly NotFoundOnlyRoute[]
  /** Observed live base prefix of the explored non-404 (`2xx`/`401`/`403`) shapes (`[]`: none dominant yet). */
  readonly observedLivePrefixes: readonly string[]
  /** `404`-only routes spelled without that prefix (`mountedLive`: the prefixed spelling answered live). */
  readonly unprefixedNotFoundOnly: readonly UnprefixedNotFoundRoute[]
}

/** Every raw probe-coverage list the Root reads (ledger queries + the prove thrash tally). */
export interface RouteProbeCoverage extends RouteLedgerProbeCoverage {
  readonly thrashRoutes: readonly ThrashRoute[]
}

/** Run-scoped tally of non-confirmed kernel proves per operation (fed by every non-dry-run `runProofScript`). */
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
      case 'no_round':
      case 'host_unarmed':
      case 'kernel_open':
      case 'transient':
        this.nonConfirming.set(d.operationKey, (this.nonConfirming.get(d.operationKey) ?? 0) + 1)
        return
      default:
        assertNever(d.kind, 'ProveDispositionKind')
    }
  }

  /** Operations settled non-confirmed more than once and never confirmed: most attempts first, ties in op order. */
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
