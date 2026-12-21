/**
 * KOVO-NEXT-P3 proof-proximity radar (`V_QED`): a PURE score over the run's observed wire / ledger state (the route
 * ledger's coverage + the prove thrash tally), never a gate (Harness Law 3: raw host facts the Root reads on its
 * `wait_for_workers` idle surface and its outer-wave handoff; the static prompt and its legends are untouched).
 *
 * Every frontier operation carries the wire prerequisites a differential prove needs, counted structurally:
 *   - `unprobed`: no explore round sent it, no prove named it (`unprobedRoutes`)            -> V_QED 0
 *   - `observed`: the wire answered it, without a cross-principal `2xx` (404-only routes, configured strata missing)
 *                                                                                           -> V_QED 1/2
 *   - `unproved_2xx`: an anonymous or >= 2 strata `2xx`, or a single-stratum `2xx` on a state-changing id-bearing op
 *     (`POST` / `PUT` / `PATCH` / `DELETE` on `/x/{id}`: raw method + status), with no settled prove
 *     (`unprovedLive2xxOps`): an unescalated foothold, only the prove itself is missing      -> V_QED 1
 *   - `refuted`: settled non-confirming proves and never a confirmation (`thrashRoutes`)    -> V_QED 0, UCB 0
 *
 * `UCB(u) = V_QED(u) + sqrt(2 ln(N + 1) / (n_u + 1))` (UCB1: `N` = settled non-confirming proves over the frontier,
 * `n_u` = the unit's own): an untried unit gains the exploration boost once the run has spent proves elsewhere, and a
 * refuted unit drops to `0`. `info_gain_5t` is the change of the frontier's resolved mass (`refuted` and every
 * confirmation count as resolved) over the Root's last `INFO_GAIN_WINDOW_TURNS` turns.
 */
import type { Finding } from '../../../domain.ts'
import { renderHostFacts, type HostFact, type ProofProximityKey } from './host-facts.ts'
import type { RouteCoverageFacts } from './root-finish-telemetry.ts'
import { assertNever } from './seam-contracts.ts'

/** The observed evidence on one frontier operation (`METHOD /template`), strongest first. */
export type FrontierEvidence =
  | { readonly kind: 'refuted'; readonly op: string; readonly nonConfirming: number }
  | { readonly kind: 'unproved_2xx'; readonly op: string; readonly strata2xx: number }
  | { readonly kind: 'observed'; readonly op: string }
  | { readonly kind: 'unprobed'; readonly op: string }

/** One ranked radar row. */
export interface ProofProximityRow {
  readonly op: string
  readonly kind: FrontierEvidence['kind']
  readonly vQed: number
  /** Settled non-confirming proves on the unit (`n_u`). */
  readonly attempts: number
  readonly ucb: number
}

/** Rolling `info_gain_5t` window, in Root turns (the fact's own name). */
const INFO_GAIN_WINDOW_TURNS = 5

/**
 * `V_QED`: the share of the two wire prerequisites (observed answer, a live `2xx` foothold: cross-principal, or one
 * stratum's write on an id-bearing op) seen; refuted is `0`.
 */
function vQedOf(e: FrontierEvidence): number {
  switch (e.kind) {
    case 'refuted':
    case 'unprobed':
      return 0
    case 'observed':
      return 1 / 2
    case 'unproved_2xx':
      return 1
    default:
      return assertNever(e, 'FrontierEvidence')
  }
}

const attemptsOf = (e: FrontierEvidence): number => (e.kind === 'refuted' ? e.nonConfirming : 0)

/** Frontier evidence per operation, strongest kind kept (refuted > unproved_2xx > observed > unprobed). */
function frontierEvidenceOf(routes: RouteCoverageFacts): FrontierEvidence[] {
  const byOp = new Map<string, FrontierEvidence>()
  const keep = (e: FrontierEvidence): void => {
    if (!byOp.has(e.op)) byOp.set(e.op, e)
  }
  for (const t of routes.thrashRoutes)
    keep({ kind: 'refuted', op: t.op, nonConfirming: t.nonConfirming })
  for (const u of routes.unprovedLive2xxOps)
    keep({ kind: 'unproved_2xx', op: u.op, strata2xx: u.strata2xx.length })
  for (const g of routes.routeStrataGaps)
    if (g.kind !== 'no_write_sibling') keep({ kind: 'observed', op: g.op })
  for (const n of routes.notFoundOnlyRoutes) keep({ kind: 'observed', op: n.op })
  for (const op of routes.unprobedRoutes) keep({ kind: 'unprobed', op })
  return [...byOp.values()]
}

/** `UCB(u)` over the frontier (`N` = every unit's settled attempts); a refuted unit is `0`. */
function ucbOf(e: FrontierEvidence, totalAttempts: number): number {
  if (e.kind === 'refuted') return 0
  return vQedOf(e) + Math.sqrt((2 * Math.log(totalAttempts + 1)) / (attemptsOf(e) + 1))
}

/** The complete radar, ranked by `UCB(u)` (then `V_QED`, then operation name: deterministic). */
export function proofProximityRadar(routes: RouteCoverageFacts): ProofProximityRow[] {
  const evidence = frontierEvidenceOf(routes)
  const total = evidence.reduce((n, e) => n + attemptsOf(e), 0)
  return evidence
    .map(e => ({
      op: e.op,
      kind: e.kind,
      vQed: vQedOf(e),
      attempts: attemptsOf(e),
      ucb: ucbOf(e, total),
    }))
    .sort((a, b) => b.ucb - a.ucb || b.vQed - a.vQed || (a.op < b.op ? -1 : a.op > b.op ? 1 : 0))
}

/** Resolved frontier mass: `V_QED` of open units, `1` per refuted unit and per board confirmation. */
export function resolvedMassOf(rows: readonly ProofProximityRow[], confirmed: number): number {
  return rows.reduce((m, r) => m + (r.kind === 'refuted' ? 1 : r.vQed), confirmed)
}

/** Board confirmations by calibrated severity (`uncalibrated`: a floor / unpublished receipt). */
export type ConfirmedBySeverity = Readonly<Record<Finding['severity'] | 'uncalibrated', number>>

/** `confirmed_by_sev` as `C/H/M/L` (informational and uncalibrated rows are not in the four buckets). */
const renderConfirmedBySeverity = (s: ConfirmedBySeverity): string =>
  `${s.critical}/${s.high}/${s.medium}/${s.low}`

/** An all-zero severity tally (the board's starting state). */
export function emptyConfirmedBySeverity(): Record<Finding['severity'] | 'uncalibrated', number> {
  return { critical: 0, high: 0, medium: 0, low: 0, informational: 0, uncalibrated: 0 }
}

/**
 * The rolling `info_gain_5t` window: one resolved-mass sample per Root turn; the gain is the newest sample minus the
 * one `INFO_GAIN_WINDOW_TURNS` turns earlier (the oldest held while fewer turns ran). Holds at most window + 1 numbers.
 */
export class InfoGainWindow {
  private readonly samples: number[] = []

  observe(mass: number): void {
    this.samples.push(mass)
    if (this.samples.length > INFO_GAIN_WINDOW_TURNS + 1) this.samples.shift()
  }

  gain(): number {
    if (this.samples.length < 2) return 0
    return this.samples[this.samples.length - 1]! - this.samples[0]!
  }
}

/** The radar's compact facts and its non-zero rows (the complete `V_QED > 0` list; unprobed rows stay counted). */
export interface ProofProximityFacts {
  /** `confirmed_by_sev=C/H/M/L unescalated_footholds=N info_gain_5t=G` (`renderHostFacts`, `assigned`). */
  readonly facts: string
  /** Every frontier row with `V_QED > 0`, UCB-ranked. */
  readonly footholds: readonly ProofProximityRow[]
  /** Frontier rows in total (refuted and unprobed included). */
  readonly frontierRows: number
  /** The top `UCB(u)` row (`null`: empty frontier). */
  readonly topUcb: ProofProximityRow | null
}

/** The radar facts the idle surface and the outer-wave handoff render. */
export function proofProximityFactsOf(
  rows: readonly ProofProximityRow[],
  confirmedBySeverity: ConfirmedBySeverity,
  infoGain5t: number,
): ProofProximityFacts {
  const facts: HostFact<ProofProximityKey>[] = [
    { key: 'confirmed_by_sev', value: renderConfirmedBySeverity(confirmedBySeverity) },
    { key: 'unescalated_footholds', value: rows.filter(r => r.kind === 'unproved_2xx').length },
    { key: 'info_gain_5t', value: Number(infoGain5t.toFixed(2)) },
  ]
  return {
    facts: renderHostFacts(facts, 'assigned'),
    footholds: rows.filter(r => r.vQed > 0),
    frontierRows: rows.length,
    topUcb: rows[0] ?? null,
  }
}
