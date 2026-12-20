/**
 * The Root's ONE raw-fact `finish_scan` reflection (DJ-2 S4): the first otherwise-accepted `finish_scan` of a run that
 * still holds a real share of its bounded runway (every bounded dimension, operator USD budget and wall window, above
 * {@link FINISH_REFLECTION_RUNWAY_SHARE}) while nothing is confirmed, or live `2xx` operations stay unproved, or
 * observed operations miss configured authenticated strata, is answered once with the concrete host facts behind it:
 * the unproved live `2xx` operations, the `(stratum, METHOD /template)` pairs no sighting came from, the open tier-0
 * obligations and the unprobed route families, complete and unclipped. The next `finish_scan` is applied as written.
 *
 * Harness Law 3: raw host facts only (no verdict, no coaching, no turn or count gate); the reflection is appended as a
 * tool result (never a prefix rewrite) and fires at most once per run, so a Root that re-calls `finish_scan` is never
 * looped. An unbounded run (no budget, no deadline), an exhausted dimension, or a run with no concrete fact to list
 * never reflects.
 */
import type { RouteLedgerCoverage } from './swarm-route-ledger.ts'

/** Share of a bounded runway dimension still left above which a premature `finish_scan` reflects once (brief DJ-2 S4). */
const FINISH_REFLECTION_RUNWAY_SHARE = 0.15

/** The raw run facts one reflection reads (all host-owned). */
interface FinishReflectionInput {
  readonly confirmed: number
  readonly budgetUsd: number
  readonly spendUsd: number
  readonly elapsedSec: number
  /** Seconds to the run deadline (`null`: no deadline). */
  readonly secondsLeft: number | null
  readonly routes: RouteLedgerCoverage
  /** Open tier-0 obligations as `METHOD /template oracle`. */
  readonly tier0Open: readonly string[]
  readonly unprobedRouteFamilies: readonly string[]
}

/** Runway share left per bounded dimension (`[]`: the run is unbounded). */
function runwayShares(i: FinishReflectionInput): { readonly dim: string; readonly share: number }[] {
  const out: { dim: string; share: number }[] = []
  if (i.budgetUsd > 0 && Number.isFinite(i.budgetUsd))
    out.push({ dim: 'budget', share: Math.max(0, 1 - i.spendUsd / i.budgetUsd) })
  if (i.secondsLeft !== null) {
    const window = i.elapsedSec + i.secondsLeft
    out.push({ dim: 'wall', share: window > 0 ? i.secondsLeft / window : 0 })
  }
  return out
}

/**
 * The reflection text, or `null` when this `finish_scan` applies as written (unbounded or spent runway, no trigger,
 * or no concrete fact to list). The caller fires it at most once per run.
 */
export function renderFinishReflection(i: FinishReflectionInput): string | null {
  const shares = runwayShares(i)
  if (shares.length === 0 || shares.some(s => s.share <= FINISH_REFLECTION_RUNWAY_SHARE)) return null
  const unproved = i.routes.unprovedLive2xxOps
  const strata = i.routes.routeStrataGaps.flatMap(g =>
    g.kind === 'missing_strata' ? g.missing.map(m => `${m} ${g.op}`) : [],
  )
  if (i.confirmed > 0 && unproved.length === 0 && strata.length === 0) return null
  const lists: [string, readonly string[]][] = [
    ['unproved_2xx_ops', unproved.map(u => `${u.op} strata_2xx=${u.strata2xx.join('|')}`)],
    ['untested_strata', strata],
    ['tier0_open', i.tier0Open],
    ['unprobed_route_families', i.unprobedRouteFamilies],
  ]
  if (lists.every(([, rows]) => rows.length === 0)) return null
  const runway = shares.map(s => `${s.dim}_left=${Math.round(s.share * 100)}%`).join(' ')
  return [
    `[host facts] finish_scan not applied (one-time runway reflection; the next finish_scan applies): ` +
      `confirmed=${i.confirmed} ${runway}`,
    ...lists.flatMap(([name, rows]) =>
      rows.length === 0 ? [] : [`${name} (${rows.length}):`, ...rows.map(r => `  ${r}`)],
    ),
  ].join('\n')
}
