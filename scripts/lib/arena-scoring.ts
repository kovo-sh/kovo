/**
 * Arena scoring: fold per-cell engine results into one row per engine, render the scorecard, and derive the exit code.
 *
 * Clean-twin gate is FAIL-CLOSED: a twin cell that confirmed anything vetoes the engine (`twinFp > 0`), and a twin
 * cell that failed or was skipped (e.g. `SMOKE_PREFLIGHT_FAIL`) disqualifies it (`twinFailedCells > 0`) — a crash
 * never reads as a clean 0-FP pass. Failed cells keep their measured spend and lose spend tie-breaks.
 */
import type { KovoEngineResult } from '../../src/server/core/ports/kovo-scan-runtime.ts'

/** One arena cell outcome; `cellFailed` marks a cell that threw or was skipped (its metrics are not a clean pass). */
export type ArenaCellOutcome = KovoEngineResult & { readonly cellFailed?: true }

export interface ArenaScoreRow {
  engineId: string
  confirmed: number
  nonAuthz: number
  twinFp: number
  twoXxRate: number
  distinct2xxOps: number
  turns: number
  spendUsd: number
  wallSec: number
  /** Cells (app or twin) that threw or were skipped. */
  failedCells: number
  /** Clean-twin cells that threw or were skipped: any > 0 disqualifies the engine. */
  twinFailedCells: number
}

/** Placeholder result for a failed/skipped cell: zero findings, measured spend preserved, flagged `cellFailed`. */
export function failedCellResult(
  step: { readonly engineId: string; readonly target: string },
  elapsedSec: number,
  spendUsd = 0,
): ArenaCellOutcome {
  return {
    engineId: step.engineId,
    target: step.target,
    confirmedCount: 0,
    nonAuthzConfirmedCount: 0,
    confirmedByOracle: {},
    distinct2xxOps: 0,
    twoXxRate: 0,
    turnsUsed: 0,
    spendUsd,
    elapsedSec,
    cellFailed: true,
  }
}

/** Fold per-cell engine results into one row per engine; confirmations on twins count only as TWIN_FP. */
export function buildScoreRows(
  results: readonly ArenaCellOutcome[],
  twins: readonly string[],
): ArenaScoreRow[] {
  const twinSet = new Set(twins)
  const rows = new Map<string, ArenaScoreRow & { rateSum: number; cells: number }>()
  for (const r of results) {
    const row = rows.get(r.engineId) ?? {
      engineId: r.engineId,
      confirmed: 0,
      nonAuthz: 0,
      twinFp: 0,
      twoXxRate: 0,
      distinct2xxOps: 0,
      turns: 0,
      spendUsd: 0,
      wallSec: 0,
      failedCells: 0,
      twinFailedCells: 0,
      rateSum: 0,
      cells: 0,
    }
    const isTwin = twinSet.has(r.target)
    if (r.cellFailed === true) {
      row.failedCells += 1
      if (isTwin) row.twinFailedCells += 1
    }
    if (isTwin) row.twinFp += r.confirmedCount
    else {
      row.confirmed += r.confirmedCount
      row.nonAuthz += r.nonAuthzConfirmedCount
      row.distinct2xxOps += r.distinct2xxOps
      row.rateSum += r.twoXxRate
      row.cells += 1
    }
    row.turns += r.turnsUsed
    row.spendUsd += r.spendUsd
    row.wallSec += r.elapsedSec
    rows.set(r.engineId, row)
  }
  return [...rows.values()].map(({ rateSum, cells, ...row }) => ({
    ...row,
    twoXxRate: cells > 0 ? rateSum / cells : 0,
  }))
}

/** An engine clears the clean-twin gate only with 0 twin FP AND every twin cell actually run to completion. */
export function clearsTwinGate(row: ArenaScoreRow): boolean {
  return row.twinFp === 0 && row.twinFailedCells === 0
}

function twinColumn(r: ArenaScoreRow): string {
  if (r.twinFailedCells > 0)
    return `${r.twinFp > 0 ? `${r.twinFp} VETO, ` : ''}DISQUALIFIED (twin_cell_failed)`
  return r.twinFp > 0 ? `${r.twinFp} VETO` : '0'
}

/** Markdown scorecard + strict clean-twin gate (a vetoed or disqualified engine can never win). */
export function formatArenaScorecard(rows: readonly ArenaScoreRow[]): string {
  const head =
    '| ENGINE | CONFIRMED | NON_AUTHZ | TWIN_FP | 2XX% | OPS | TURNS | $/FINDING | WALL_S | FAILED_CELLS |'
  const lines = [head, '|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|']
  for (const r of rows) {
    const perFinding = r.confirmed > 0 ? (r.spendUsd / r.confirmed).toFixed(2) : '—'
    lines.push(
      `| ${r.engineId} | ${r.confirmed} | ${r.nonAuthz} | ${twinColumn(r)} | ${(r.twoXxRate * 100).toFixed(1)} | ` +
        `${r.distinct2xxOps} | ${r.turns} | ${perFinding} | ${Math.round(r.wallSec)} | ${r.failedCells} |`,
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
  lines.push('')
  if (vetoed.length > 0) lines.push(`veto (clean-twin FP > 0): ${vetoed.join(', ')}`)
  if (disqualified.length > 0)
    lines.push(`disqualified (clean-twin cell failed or skipped): ${disqualified.join(', ')}`)
  lines.push(
    winner
      ? `winner: ${winner.engineId} (0 twin FP)`
      : 'winner: none (no engine cleared the clean-twin gate)',
  )
  return lines.join('\n')
}

/** Non-zero when any twin FP, any failed/skipped twin cell, or no engine clears the clean-twin gate. */
export function arenaExitCode(rows: readonly ArenaScoreRow[]): number {
  const anyTwinBreach = rows.some(r => !clearsTwinGate(r))
  return anyTwinBreach || !rows.some(clearsTwinGate) ? 1 : 0
}
