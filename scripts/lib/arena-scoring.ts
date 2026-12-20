/**
 * Arena scoring: fold per-cell engine results into one row per engine, render the scorecard, and derive the exit code.
 *
 * Clean-twin gate is FAIL-CLOSED: a twin cell that confirmed anything vetoes the engine (`twinFp > 0`), and a twin
 * cell that failed or was skipped (e.g. `SMOKE_PREFLIGHT_FAIL`) disqualifies it (`twinFailedCells > 0`) — a crash
 * never reads as a clean 0-FP pass. Failed cells keep their measured spend and lose spend tie-breaks.
 *
 * Fairness gate (ARENA-FAIRNESS-GATE a, structural — no numeric thresholds): a winner is crowned only for a fair race.
 * Any of `PREMATURE_NON_BUDGET_STOP`, `TARGET_LIVENESS_LOST`, `COHORT_ASYMMETRY`, or `TWIN_CELL_FAILED` replaces the
 * `WINNER:` line with `INCONCLUSIVE (FAIRNESS_VIOLATION: <codes>)`. A `target_died` cell is never scored as 0
 * confirmed: it is excluded from the confirmed columns and from the paired head-to-head cohort.
 *
 * Coverage columns (C39-W0-F): `TIER0%` (closed / total host tier-0 obligations), `CONVERGED` (cells whose host
 * coverage summary shows the frontier exhausted / cells with a summary), and `GT_C` (black-box ground-truth coverage,
 * covered / total). Each renders `—` when no cell carried a host `coverageSummary` (legacy runs).
 */
import type { KovoEngineResult } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import {
  COVERAGE_SUMMARY_VERIFIED_COUNTER,
  coverageConverged,
  formatPrematureStop,
  isPrematureNonBudgetStop,
  verifyHostCoverageSummary,
  type CellStopAccounting,
  type HostCoverageSummary,
} from './arena-fairness.ts'

/** An arena target is a vulnerable app or its clean twin. */
export type ArenaTargetRole = 'app' | 'twin'

/** Stop reason recorded on a cell that threw or was skipped before the engine could report one. */
export const CELL_FAILED_STOP_REASON = 'cell_failed'

/**
 * One arena cell outcome. `stopReason` / `budgetUsd` are recorded on every cell; `cellFailed` marks a cell that threw
 * or was skipped; `targetDied` marks a cell whose target lost liveness (excluded from scoring, never a 0); and
 * `connRefused` counts transport `ECONNREFUSED` failures the cell observed.
 */
export type ArenaCellOutcome = KovoEngineResult & {
  /** The cell's target role: confirmations on a `twin` cell are clean-twin false positives (TWIN_FP). */
  readonly role: ArenaTargetRole
  readonly stopReason: string
  readonly budgetUsd: number
  /** Host-attested snapshot taken before the engine could report its breakdown. */
  readonly partialResult?: true
  /**
   * In-process cells score distinct persisted findings (`persistedCellConfirmations`); the per-oracle split has no
   * persisted basis, so NON_AUTHZ never sums these cells (bench cells report their own split and leave this unset).
   */
  readonly confirmationBasis?: 'persisted_findings'
  /** The engine's self-reported confirmations on a completed in-process cell: diagnostic only, never scored. */
  readonly engineReportedConfirmed?: number
  readonly cellFailed?: true
  readonly targetDied?: true
  readonly connRefused?: number
  /** Host-produced coverage accounting at stop; absent on legacy cells. */
  readonly coverageSummary?: HostCoverageSummary
}

export interface ArenaScoreRow {
  engineId: string
  confirmed: number
  /** Sum from completed app cells, or null when no app cell reported a breakdown. */
  nonAuthz: number | null
  twinFp: number
  twoXxRate: number
  distinct2xxOps: number
  turns: number
  spendUsd: number
  /** Sum of the per-cell USD budgets (denominator of `BUDGET_UTIL`). */
  budgetUsd: number
  wallSec: number
  /** Cells (app or twin) that threw or were skipped. */
  failedCells: number
  /** Clean-twin cells that threw or were skipped: any > 0 disqualifies the engine. */
  twinFailedCells: number
  /** Clean-twin cells scored for this engine (any outcome): 0 means the twin gate was never exercised. */
  twinCells: number
  /** Cells whose target lost liveness (`target_died`): excluded from the confirmed columns. */
  targetDiedCells: number
  /** Completed cells that stopped early on a non-budget/clock stop with budget unspent and nothing confirmed. */
  prematureStops: number
  /** Cells stopped by an external signal. */
  interruptedCells?: number
  /** Cells that observed at least one transport `ECONNREFUSED`. */
  connRefusedCells: number
  /** Host coverage aggregate; absent when no scored cell carried a `coverageSummary` (columns render `—`). */
  coverage?: ArenaCoverageRow
}

/** Host coverage summaries folded over one engine's scored (non-`target_died`) cells. */
export interface ArenaCoverageRow {
  /** Cells carrying a host `coverageSummary`. */
  cells: number
  /** Host tier-0 obligations summed over `cells`, and how many were still open at stop. */
  tier0Total: number
  tier0Open: number
  /** Cells whose summary shows the frontier exhausted. */
  convergedCells: number
  /** Black-box ground-truth coverage summed over cells reporting `gtC`. */
  gtcCovered: number
  gtcTotal: number
  gtcCells: number
}

export type FairnessCode =
  | 'PREMATURE_NON_BUDGET_STOP'
  | 'TARGET_LIVENESS_LOST'
  | 'COHORT_ASYMMETRY'
  | 'TWIN_CELL_FAILED'

/** Paired-cohort metrics: one engine over the targets every engine completed cleanly. */
export interface PairedCohortRow {
  readonly engineId: string
  readonly confirmed: number
  readonly spendUsd: number
}

export interface ArenaFairnessReport {
  readonly codes: readonly FairnessCode[]
  readonly prematureStops: readonly CellStopAccounting[]
  readonly livenessLost: readonly {
    readonly engineId: string
    readonly target: string
    readonly reason: 'target_died' | 'conn_refused'
  }[]
  /** Engines with a failed / stranded / `target_died` cell or a target set different from the race cohort. */
  readonly asymmetricEngines: readonly string[]
  /** App targets every engine completed cleanly (the paired head-to-head cohort). */
  readonly pairedTargets: readonly string[]
  readonly paired: readonly PairedCohortRow[]
  /** Fairness counters (`fairness.coverage_summary_verified`: cells whose host coverage summary was verified). */
  readonly counters: Readonly<Record<string, number>>
}

/** Distinct persisted confirmed findings of a cell's run (`persistedCellConfirmations`, the one scoring basis). */
export type PersistedCellConfirmations = Pick<
  KovoEngineResult,
  'confirmedCount' | 'nonAuthzConfirmedCount' | 'confirmedByOracle'
> & { readonly confirmationBasis: 'persisted_findings' }

/**
 * Placeholder result for a failed/skipped cell, flagged `cellFailed` with measured spend preserved. A cell whose run
 * already persisted confirmed findings before it failed (`root_failed`, a thrown engine) keeps them: a crash never
 * erases a finding to 0 (on a twin cell they still count as TWIN_FP). Zero findings only when nothing was measured.
 */
export function failedCellResult(
  step: {
    readonly engineId: string
    readonly target: string
    readonly role: ArenaTargetRole
    readonly budgetUsd: number
  },
  elapsedSec: number,
  spendUsd = 0,
  persisted: PersistedCellConfirmations | null = null,
): ArenaCellOutcome {
  return {
    engineId: step.engineId,
    target: step.target,
    role: step.role,
    confirmedCount: 0,
    nonAuthzConfirmedCount: 0,
    confirmedByOracle: {},
    distinct2xxOps: 0,
    twoXxRate: 0,
    turnsUsed: 0,
    spendUsd,
    elapsedSec,
    stopReason: CELL_FAILED_STOP_REASON,
    budgetUsd: step.budgetUsd,
    ...persisted,
    cellFailed: true,
  }
}

/** Re-mark a cell whose target lost liveness as `target_died` (excluded from scoring instead of a failed 0). */
export function markTargetDied(cell: ArenaCellOutcome): ArenaCellOutcome {
  const { cellFailed: _failed, ...rest } = cell
  const stopReason = cell.stopReason === CELL_FAILED_STOP_REASON ? 'target_died' : cell.stopReason
  return { ...rest, stopReason, targetDied: true }
}

const cleanCell = (r: ArenaCellOutcome): boolean => r.cellFailed !== true && r.targetDied !== true
const signalStopped = (r: ArenaCellOutcome): boolean => r.stopReason === 'signal'
const pairedCell = (r: ArenaCellOutcome): boolean => cleanCell(r) && !signalStopped(r)
const isPremature = (r: ArenaCellOutcome): boolean => cleanCell(r) && isPrematureNonBudgetStop(r)

/** Fold per-cell engine results into one row per engine; confirmations on twin cells count only as TWIN_FP. */
export function buildScoreRows(results: readonly ArenaCellOutcome[]): ArenaScoreRow[] {
  const rows = new Map<string, ArenaScoreRow & { rateSum: number; cells: number }>()
  for (const r of results) {
    const row = rows.get(r.engineId) ?? {
      engineId: r.engineId,
      confirmed: 0,
      nonAuthz: null,
      twinFp: 0,
      twoXxRate: 0,
      distinct2xxOps: 0,
      turns: 0,
      spendUsd: 0,
      budgetUsd: 0,
      wallSec: 0,
      failedCells: 0,
      twinFailedCells: 0,
      twinCells: 0,
      targetDiedCells: 0,
      prematureStops: 0,
      connRefusedCells: 0,
      rateSum: 0,
      cells: 0,
    }
    const isTwin = r.role === 'twin'
    if (isTwin) row.twinCells += 1
    if (r.cellFailed === true) {
      row.failedCells += 1
      if (isTwin) row.twinFailedCells += 1
    }
    if ((r.connRefused ?? 0) > 0) row.connRefusedCells += 1
    if (signalStopped(r)) row.interruptedCells = (row.interruptedCells ?? 0) + 1
    if (isPremature(r)) row.prematureStops += 1
    const cov = r.coverageSummary
    if (cov !== undefined && r.targetDied !== true) {
      const c = (row.coverage ??= {
        cells: 0,
        tier0Total: 0,
        tier0Open: 0,
        convergedCells: 0,
        gtcCovered: 0,
        gtcTotal: 0,
        gtcCells: 0,
      })
      c.cells += 1
      c.tier0Total += cov.tier0Total
      c.tier0Open += cov.tier0Open
      if (coverageConverged(cov)) c.convergedCells += 1
      if (cov.gtC !== undefined) {
        c.gtcCovered += cov.gtC.covered
        c.gtcTotal += cov.gtC.total
        c.gtcCells += 1
      }
    }
    if (r.targetDied === true) row.targetDiedCells += 1
    else if (isTwin) row.twinFp += r.confirmedCount
    else {
      row.confirmed += r.confirmedCount
      if (pairedCell(r) && r.partialResult !== true && r.confirmationBasis === undefined)
        row.nonAuthz = (row.nonAuthz ?? 0) + r.nonAuthzConfirmedCount
      row.distinct2xxOps += r.distinct2xxOps
      row.rateSum += r.twoXxRate
      row.cells += 1
    }
    row.turns += r.turnsUsed
    row.spendUsd += r.spendUsd
    row.budgetUsd += r.budgetUsd
    row.wallSec += r.elapsedSec
    rows.set(r.engineId, row)
  }
  return [...rows.values()].map(({ rateSum, cells, ...row }) => ({
    ...row,
    twoXxRate: cells > 0 ? rateSum / cells : 0,
  }))
}

/** Fairness codes derivable from the folded rows alone (the scorecard can never skip them). */
function rowFairnessCodes(rows: readonly ArenaScoreRow[]): Set<FairnessCode> {
  const codes = new Set<FairnessCode>()
  for (const r of rows) {
    if (r.prematureStops > 0) codes.add('PREMATURE_NON_BUDGET_STOP')
    if (r.targetDiedCells > 0 || r.connRefusedCells > 0) codes.add('TARGET_LIVENESS_LOST')
    if (r.failedCells > 0 || r.targetDiedCells > 0) codes.add('COHORT_ASYMMETRY')
    if (r.twinFailedCells > 0) codes.add('TWIN_CELL_FAILED')
  }
  return codes
}

const FAIRNESS_ORDER: readonly FairnessCode[] = [
  'PREMATURE_NON_BUDGET_STOP',
  'TARGET_LIVENESS_LOST',
  'COHORT_ASYMMETRY',
  'TWIN_CELL_FAILED',
]

/** Structural fairness of a whole race: premature stops, liveness loss, cohort symmetry, failed twin cells. */
export function evaluateArenaFairness(results: readonly ArenaCellOutcome[]): ArenaFairnessReport {
  const codes = rowFairnessCodes(buildScoreRows(results))
  const twinTargets = new Set(results.filter(r => r.role === 'twin').map(r => r.target))
  const allTargets = new Set(results.map(r => r.target))
  const byEngine = new Map<string, ArenaCellOutcome[]>()
  for (const r of results) byEngine.set(r.engineId, [...(byEngine.get(r.engineId) ?? []), r])
  const asymmetric = [...byEngine]
    .filter(([, cells]) => {
      const covered = new Set(cells.map(c => c.target))
      return cells.some(c => !cleanCell(c)) || [...allTargets].some(t => !covered.has(t))
    })
    .map(([engineId]) => engineId)
  if (asymmetric.length > 0) codes.add('COHORT_ASYMMETRY')
  const pairedTargets = [...allTargets].filter(
    t =>
      !twinTargets.has(t) &&
      [...byEngine.values()].every(cells => cells.some(c => c.target === t && pairedCell(c))),
  )
  const pairedSet = new Set(pairedTargets)
  const paired = [...byEngine].map(([engineId, cells]) => {
    const inCohort = cells.filter(c => pairedSet.has(c.target) && pairedCell(c))
    return {
      engineId,
      confirmed: inCohort.reduce((n, c) => n + c.confirmedCount, 0),
      spendUsd: inCohort.reduce((n, c) => n + c.spendUsd, 0),
    }
  })
  const livenessLost = results.flatMap(r => [
    ...(r.targetDied === true
      ? [{ engineId: r.engineId, target: r.target, reason: 'target_died' as const }]
      : []),
    ...((r.connRefused ?? 0) > 0
      ? [{ engineId: r.engineId, target: r.target, reason: 'conn_refused' as const }]
      : []),
  ])
  return {
    codes: FAIRNESS_ORDER.filter(c => codes.has(c)),
    prematureStops: results.filter(isPremature).map(r => ({
      engineId: r.engineId,
      target: r.target,
      stopReason: r.stopReason,
      spendUsd: r.spendUsd,
      budgetUsd: r.budgetUsd,
      confirmedCount: r.confirmedCount,
      ...(r.coverageSummary === undefined ? {} : { coverageSummary: r.coverageSummary }),
    })),
    livenessLost,
    asymmetricEngines: asymmetric,
    pairedTargets,
    paired,
    counters: {
      [COVERAGE_SUMMARY_VERIFIED_COUNTER]: results.filter(
        r => cleanCell(r) && verifyHostCoverageSummary(r) !== 'absent',
      ).length,
    },
  }
}

/**
 * An engine clears the clean-twin gate only with >= 1 scored twin cell (a twin-less engine never passes vacuously),
 * 0 twin FP, and every twin cell actually run to completion.
 */
export function clearsTwinGate(row: ArenaScoreRow): boolean {
  return row.twinCells > 0 && row.twinFp === 0 && row.twinFailedCells === 0
}

function twinColumn(r: ArenaScoreRow): string {
  if (r.twinCells === 0) return 'NO_TWIN'
  if (r.twinFailedCells > 0)
    return `${r.twinFp > 0 ? `${r.twinFp} VETO, ` : ''}DISQUALIFIED (twin_cell_failed)`
  return r.twinFp > 0 ? `${r.twinFp} VETO` : '0'
}

const confirmedPerUsd = (confirmed: number, spendUsd: number): string =>
  spendUsd > 0 ? (confirmed / spendUsd).toFixed(2) : '—'

const hasInterruptedCells = (rows: readonly ArenaScoreRow[]): boolean =>
  rows.some(r => (r.interruptedCells ?? 0) > 0)

function fairnessLines(f: ArenaFairnessReport): string[] {
  const lines = [f.codes.length > 0 ? `fairness: ${f.codes.join(', ')}` : 'fairness: OK']
  const verified = f.counters[COVERAGE_SUMMARY_VERIFIED_COUNTER] ?? 0
  if (verified > 0) lines.push(`  ${COVERAGE_SUMMARY_VERIFIED_COUNTER}=${verified}`)
  for (const p of f.prematureStops) lines.push(`  ${formatPrematureStop(p)}`)
  for (const l of f.livenessLost)
    lines.push(`  TARGET_LIVENESS_LOST engine=${l.engineId} target=${l.target} reason=${l.reason}`)
  if (f.asymmetricEngines.length > 0)
    lines.push(`  COHORT_ASYMMETRY engines=${f.asymmetricEngines.join(',')}`)
  lines.push(
    `paired cohort (${f.pairedTargets.length} targets: ${f.pairedTargets.join(',') || '—'}):`,
  )
  for (const p of f.paired)
    lines.push(
      `  ${p.engineId}: CONFIRMED=${p.confirmed} SPEND_USD=${p.spendUsd.toFixed(2)} ` +
        `CONFIRMED/$=${confirmedPerUsd(p.confirmed, p.spendUsd)}`,
    )
  return lines
}

/** `TIER0% | CONVERGED | GT_C` cells; `—` when no cell carried a host coverage summary (legacy runs). */
function coverageColumns(r: ArenaScoreRow): string {
  const c = r.coverage
  if (c === undefined) return '— | — | —'
  const tier0 =
    c.tier0Total > 0 ? `${(((c.tier0Total - c.tier0Open) / c.tier0Total) * 100).toFixed(1)}%` : '—'
  const gtc = c.gtcCells > 0 ? `${c.gtcCovered}/${c.gtcTotal}` : '—'
  return `${tier0} | ${c.convergedCells}/${c.cells} | ${gtc}`
}

/**
 * Markdown scorecard + strict clean-twin gate (a vetoed or disqualified engine can never win) + fairness banner.
 * Without a full-race `fairness` report the row-derivable fairness codes still gate the banner.
 */
export function formatArenaScorecard(
  rows: readonly ArenaScoreRow[],
  fairness?: ArenaFairnessReport,
  interrupted = false,
): string {
  const head =
    '| ENGINE | CONFIRMED | NON_AUTHZ | TWIN_FP | 2XX% | OPS | TURNS | $/FINDING | WALL_S | FAILED_CELLS |' +
    ' CONFIRMED/$ | BUDGET_UTIL | TIER0% | CONVERGED | GT_C |'
  const lines = [
    head,
    '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|',
  ]
  for (const r of rows) {
    const perFinding = r.confirmed > 0 ? (r.spendUsd / r.confirmed).toFixed(2) : '—'
    const util = r.budgetUsd > 0 ? `${((r.spendUsd / r.budgetUsd) * 100).toFixed(1)}%` : '—'
    lines.push(
      `| ${r.engineId} | ${r.confirmed} | ${r.nonAuthz ?? '—'} | ${twinColumn(r)} | ${(r.twoXxRate * 100).toFixed(1)} | ` +
        `${r.distinct2xxOps} | ${r.turns} | ${perFinding} | ${Math.round(r.wallSec)} | ${r.failedCells} | ` +
        `${confirmedPerUsd(r.confirmed, r.spendUsd)} | ${util} | ${coverageColumns(r)} |`,
    )
  }
  // Tie-break: more confirmations, then fewer failed cells (partial spend never wins), then lower spend.
  const winner = rows
    .filter(clearsTwinGate)
    .sort(
      (a, b) =>
        b.confirmed - a.confirmed || a.failedCells - b.failedCells || a.spendUsd - b.spendUsd,
    )[0]
  const vetoed = rows.filter(r => r.twinFp > 0).map(r => r.engineId)
  const disqualified = rows.filter(r => r.twinFailedCells > 0).map(r => r.engineId)
  const untwinned = rows.filter(r => r.twinCells === 0).map(r => r.engineId)
  lines.push('')
  if (vetoed.length > 0) lines.push(`veto (clean-twin FP > 0): ${vetoed.join(', ')}`)
  if (untwinned.length > 0)
    lines.push(`disqualified (no clean-twin cell scored): ${untwinned.join(', ')}`)
  if (disqualified.length > 0)
    lines.push(`disqualified (clean-twin cell failed or skipped): ${disqualified.join(', ')}`)
  const codes = fairness
    ? fairness.codes
    : FAIRNESS_ORDER.filter(c => rowFairnessCodes(rows).has(c))
  if (fairness) lines.push(...fairnessLines(fairness))
  else if (codes.length > 0) lines.push(`fairness: ${codes.join(', ')}`)
  if (interrupted || hasInterruptedCells(rows)) lines.push('INCONCLUSIVE (RACE_INTERRUPTED)')
  else if (codes.length > 0) lines.push(`INCONCLUSIVE (FAIRNESS_VIOLATION: ${codes.join(', ')})`)
  else
    lines.push(
      winner
        ? `WINNER: ${winner.engineId} (0 twin FP)`
        : 'WINNER: none (no engine cleared the clean-twin gate)',
    )
  return lines.join('\n')
}

/** Non-zero when any twin FP / failed or missing twin cell, no engine clears the clean-twin gate, or the race was unfair. */
export function arenaExitCode(
  rows: readonly ArenaScoreRow[],
  fairness?: ArenaFairnessReport,
): number {
  const anyTwinBreach = rows.some(r => !clearsTwinGate(r))
  const unfair = (fairness?.codes.length ?? rowFairnessCodes(rows).size) > 0
  return anyTwinBreach || unfair || hasInterruptedCells(rows) || !rows.some(clearsTwinGate) ? 1 : 0
}
