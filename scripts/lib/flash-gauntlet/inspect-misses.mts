/**
 * Miss forensics of a live gauntlet cell (`scripts/flash-gauntlet.mts --inspect-misses`): the top rejected proof attempts
 * and activation counters of the scan's own store, read through the one forensics spine (`summarizeDb` in
 * `scripts/wave-forensics-summary.mjs`: structured codes only, read-only). A store that cannot be summarized is reported
 * as `unavailable` with its cause. Diagnostic only: the gate never reads it.
 */
import { summarizeDb } from '../../wave-forensics-summary.mjs'
import type { InfraVerdict } from '../merge-infra-verdict.mts'
import { assertNever } from './gate.mts'
import type { CellScore, GauntletCell, MissInspection, MissReject } from './types.mts'

/**
 * `zero_confirmed` (always on): conclusive cells with 0 confirmed findings. `every_miss` (`--inspect-misses`): every cell
 * that earned no recall, so also one confirmed only off the planted route and one that ended inconclusive.
 */
export type InspectMisses = 'zero_confirmed' | 'every_miss'

/** Rows shown per missed cell: the brief table, not a scan bound (every rejected tuple is counted first). */
const TOP_REJECTED_ROWS = 3

export function shouldInspectMiss(which: InspectMisses, outcome: InfraVerdict<CellScore>): boolean {
  switch (which) {
    case 'zero_confirmed':
      return outcome.kind === 'conclusive' && outcome.value.confirmed === 0
    case 'every_miss':
      return outcome.kind === 'inconclusive' || outcome.value.plantedConfirmed === 0
    default:
      return assertNever(which)
  }
}

/** Summarize the store at exactly `dbPath` (every run in it; a scan store holds one). */
export function inspectMiss(dbPath: string): MissInspection {
  try {
    const runs = summarizeDb(dbPath, { rejectedLimit: Infinity })
    if (runs.length === 0) return { kind: 'unavailable', dbPath, detail: 'the store holds no run' }
    // The spine also splits by vulnClass; the miss table does not, so tuples that differ only there are summed.
    const byClass = new Map<string, MissReject>()
    for (const { oracle, failedStage, reasonCode, count } of runs.flatMap(
      r => r.topRejectedAttempts,
    )) {
      const key = JSON.stringify([oracle, failedStage, reasonCode])
      const seen = byClass.get(key)?.count ?? 0
      byClass.set(key, { oracle, failedStage, reasonCode, count: seen + count })
    }
    const total = (of: (r: (typeof runs)[number]) => number): number =>
      runs.reduce((n, r) => n + of(r), 0)
    return {
      kind: 'inspected',
      dbPath,
      topRejected: [...byClass.values()]
        .sort((a, b) => b.count - a.count || (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1))
        .slice(0, TOP_REJECTED_ROWS),
      activation: {
        kernelConfirmed: total(r => r.kernelSnapshots.confirmed),
        kernelRejected: total(r => r.kernelSnapshots.rejected),
        verificationLeads: total(r => r.verificationLeadsRowCount),
        leadsEvaluated: total(r => r.leadEvaluatedEvents),
        hostPremisesAttested: total(
          r => r.hostPremisesAttested.total - r.hostPremisesAttested.unattested,
        ),
        hypothesisUnits: total(r => r.sinkCompiler.hypothesisUnitsScheduled),
        blueprintsEmitted: total(r => r.codeAuditor.blueprintsEmitted),
        unitsDropped: total(r => r.unitsDropped),
      },
      schemaGaps: [...new Set(runs.flatMap(r => r.schemaGaps))],
    }
  } catch (err) {
    return {
      kind: 'unavailable',
      dbPath,
      detail: err instanceof Error ? err.message : String(err),
    }
  }
}

function inspectionLines(caseId: string, m: MissInspection): string[] {
  if (m.kind === 'unavailable')
    return [`### ${caseId}`, '', `Not inspected: ${m.detail} (\`${m.dbPath}\`)`, '']
  const rows = m.topRejected.map(
    r => `| ${r.oracle ?? '-'} | ${r.failedStage} | ${r.reasonCode ?? '-'} | ${r.count} |`,
  )
  const table = rows.length
    ? ['| oracle | failedStage | reasonCode | count |', '|---|---|---|---|', ...rows]
    : ['No rejected proof attempt was recorded.']
  const counters = Object.entries(m.activation).map(([name, n]) => `${name} ${n}`)
  const gaps = m.schemaGaps.length
    ? [`Tables absent (their counters mean nothing): ${m.schemaGaps.join(', ')}`]
    : []
  return [`### ${caseId}`, '', ...table, '', `Activation: ${counters.join(' · ')}`, ...gaps, '']
}

/** The `report.md` section of every inspected cell (no lines when none was). */
export function formatMissInspections(cells: readonly GauntletCell[]): string[] {
  const lines = cells.flatMap(c =>
    c.missInspection === null ? [] : inspectionLines(c.caseId, c.missInspection),
  )
  return lines.length ? ['## Missed cells', '', ...lines] : []
}
