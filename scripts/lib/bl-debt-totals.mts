/**
 * Shrink-only Bitter-Lesson debt totals beside the per-subdir `regexHits` / `wordlistSets` counts of
 * `scripts/check-bl-heuristic-ratchet.mts`:
 *
 * - `rejectedSyntacticTags`: `@syntactic-regex` tags the shared grammar (`syntactic-tag.mts`) rejects. The BL scan
 *   still honours them (the hard-fenced kernel tags await retagging), so this cap is what keeps the backlog from
 *   growing: a new free-text tag fails the ratchet instead of silently exempting a heuristic.
 * - `V2_map_entries` .. `V5_inline_probed_array`, `lookup_record`: the counted vocabulary sources of
 *   `bl-vocabulary-source.mts` beyond the ratcheted `V1_frozen_list` (= `wordlistSets`).
 *
 * Totals only, over the whole scan root; both sides of the comparison are fresh scans.
 */
import type { BlFileScan } from './bl-audit-debt.mts'

export const BL_DEBT_METRICS = [
  'rejectedSyntacticTags',
  'V2_map_entries',
  'V3_split_literal',
  'V4_probed_binding',
  'V5_inline_probed_array',
  'lookup_record',
] as const
export type BlDebtMetric = (typeof BL_DEBT_METRICS)[number]
export type BlDebtTotals = Readonly<Record<BlDebtMetric, number>>

/** Whole-root totals plus the per-file counts behind them (non-zero entries only; they name the files that grew). */
export interface BlDebt {
  readonly totals: BlDebtTotals
  readonly files: Readonly<Record<BlDebtMetric, Readonly<Record<string, number>>>>
}

function fileDebt(f: BlFileScan): BlDebtTotals {
  const { V2_map_entries, V3_split_literal, V4_probed_binding } = f.vocabulary
  const { V5_inline_probed_array, lookup_record } = f.vocabulary
  return {
    rejectedSyntacticTags: f.exemptions.filter(e => e.kind === 'rejected_syntactic_tag').length,
    ...{ V2_map_entries, V3_split_literal, V4_probed_binding },
    ...{ V5_inline_probed_array, lookup_record },
  }
}

/** Debt of one scan (every file's rejected tags and counted V2..V5 / lookup_record sources). */
export function blDebtOfScan(scanned: readonly BlFileScan[]): BlDebt {
  const perMetric = <T,>(zero: () => T) =>
    Object.fromEntries(BL_DEBT_METRICS.map(m => [m, zero()])) as Record<BlDebtMetric, T>
  const totals = perMetric(() => 0)
  const files = perMetric((): Record<string, number> => ({}))
  for (const f of scanned) {
    const debt = fileDebt(f)
    for (const m of BL_DEBT_METRICS) {
      totals[m] += debt[m]
      if (debt[m] > 0) files[m][f.file] = debt[m]
    }
  }
  return { totals, files }
}

const fmtDelta = (n: number) => (n > 0 ? `+${n}` : `${n}`)

/**
 * Scan verdict lines: `growth` = per debt metric above its allowance one total line, then each file that grew on it
 * (`  <root>/<file>: <metric> +n`); `shrunk` = metrics below it.
 */
export function compareBlDebt(
  allowance: BlDebt,
  current: BlDebt,
  rootLabel: string,
): { growth: string[]; shrunk: string[] } {
  const growth: string[] = []
  const shrunk: string[] = []
  for (const metric of BL_DEBT_METRICS) {
    const was = allowance.totals[metric]
    const now = current.totals[metric]
    if (now > was) {
      growth.push(`${rootLabel} debt ${metric}: ${was} -> ${now} (${fmtDelta(now - was)})`)
      for (const [file, n] of Object.entries(current.files[metric])) {
        const delta = n - (allowance.files[metric][file] ?? 0)
        if (delta > 0) growth.push(`  ${rootLabel}/${file}: ${metric} ${fmtDelta(delta)}`)
      }
    } else if (now < was) shrunk.push(`debt ${metric}: ${fmtDelta(now - was)}`)
  }
  return { growth, shrunk }
}

/** `<root>/<file>:<line> <rejection>: <raw>` for every rejected tag of a scan (printed when that cap grows). */
export function rejectedTagLocations(scanned: readonly BlFileScan[], rootLabel: string): string[] {
  return scanned.flatMap(f =>
    f.exemptions.flatMap(e =>
      e.kind === 'rejected_syntactic_tag'
        ? [`  ${rootLabel}/${e.file}:${e.line} ${e.rejection}: ${e.raw}`]
        : [],
    ),
  )
}
