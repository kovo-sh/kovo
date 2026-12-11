/**
 * The Root's realized per-prove runway: the run's spend and wall clock per kernel prove so far, read off raw host
 * telemetry (`spend / proves_run`, `elapsed / proves_run`). A `finish_scan` held for unattempted tier-0 obligations is
 * released when either
 *   - the remaining runway (operator budget and deadline) cannot fund ONE more prove at that realized cost, or
 *   - the runway spent since the last tier-0 progress (`idle`) already reaches the realized cost of attempting every
 *     unattempted tier-0 obligation (`owed = per-prove cost at that progress mark x tier0_unattempted`): holding never
 *     costs the run more than doing the work would have, so a Root that keeps declining cannot spin the hold into a
 *     loop.
 * No invented share, turn count or constant: only the operator's runway against the run's own measured burn. Before
 * the first prove there is no realized cost: the hold then lasts until the budget or the window is spent.
 */

/** Spend, wall clock and kernel proves (any worker, any verdict) at one point of the run. */
export interface RunwayMark {
  readonly spendUsd: number
  readonly elapsedSec: number
  readonly provesRun: number
}

/** Raw runway facts at one `finish_scan` (`budgetUsd <= 0` / non-finite: unbounded; `secondsLeft === null`: none). */
export interface FinishRunwayFacts extends RunwayMark {
  readonly budgetUsd: number
  readonly secondsLeft: number | null
  readonly tier0Unattempted: number
  /** The mark of the last tier-0 progress (or of the reflection, before any). */
  readonly since: RunwayMark
}

/** Why a held `finish_scan` is applied after all (`null`: keep holding). */
export type FinishRelease = 'runway_below_prove_cost' | 'idle_covers_tier0_cost'

export type ProveRunway =
  | { readonly kind: 'unmeasured'; readonly release: null }
  | {
      readonly kind: 'measured'
      readonly usdPerProve: number
      readonly secPerProve: number
      readonly idle: RunwayCost
      readonly owed: RunwayCost
      readonly release: FinishRelease | null
    }

/** A spend + wall-clock amount. */
export interface RunwayCost {
  readonly spendUsd: number
  readonly elapsedSec: number
}

/** No prove yet: no realized cost to weigh the runway against, so the hold lasts until the runway is spent. */
const UNMEASURED: ProveRunway = { kind: 'unmeasured', release: null }

export function realizedProveRunway(f: FinishRunwayFacts): ProveRunway {
  if (!(f.provesRun > 0)) return UNMEASURED
  const usdPerProve = Math.max(0, f.spendUsd) / f.provesRun
  const secPerProve = Math.max(0, f.elapsedSec) / f.provesRun
  const bounded = f.budgetUsd > 0 && Number.isFinite(f.budgetUsd)
  const usdLeft = bounded ? Math.max(0, f.budgetUsd - f.spendUsd) : Number.POSITIVE_INFINITY
  const secLeft = f.secondsLeft ?? Number.POSITIVE_INFINITY
  const idle: RunwayCost = {
    spendUsd: Math.max(0, f.spendUsd - f.since.spendUsd),
    elapsedSec: Math.max(0, f.elapsedSec - f.since.elapsedSec),
  }
  // The owed cost is priced at the mark: idle holds never inflate the per-prove cost they are weighed against.
  const at = f.since.provesRun > 0 ? f.since : f
  const owed: RunwayCost = {
    spendUsd: (Math.max(0, at.spendUsd) / at.provesRun) * f.tier0Unattempted,
    elapsedSec: (Math.max(0, at.elapsedSec) / at.provesRun) * f.tier0Unattempted,
  }
  // A zero realized cost (an unpriced model, a frozen clock) never covers anything: only a positive cost releases.
  const covers = (spent: number, cost: number): boolean => cost > 0 && spent >= cost
  const release: FinishRelease | null =
    usdLeft < usdPerProve || secLeft < secPerProve
      ? 'runway_below_prove_cost'
      : covers(idle.spendUsd, owed.spendUsd) || covers(idle.elapsedSec, owed.elapsedSec)
        ? 'idle_covers_tier0_cost'
        : null
  return { kind: 'measured', usdPerProve, secPerProve, idle, owed, release }
}

const renderMark = (m: RunwayCost): string =>
  `$${m.spendUsd.toFixed(4)}/${Math.round(m.elapsedSec)}s`

/** `usd_per_prove=<usd> sec_per_prove=<sec> idle_since_tier0_progress=$<usd>/<sec>s tier0_unattempted_cost=...`. */
export function renderProveRunway(r: ProveRunway): string {
  if (r.kind === 'unmeasured') return 'usd_per_prove=unmeasured sec_per_prove=unmeasured'
  return (
    `usd_per_prove=${r.usdPerProve.toFixed(4)} sec_per_prove=${Math.round(r.secPerProve)} ` +
    `idle_since_tier0_progress=${renderMark(r.idle)} tier0_unattempted_cost=${renderMark(r.owed)}`
  )
}
