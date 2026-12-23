/**
 * Shrink-only Bitter-Lesson debt totals beside the per-file `regexHits` / `wordlistSets` tables of
 * `scripts/bl-heuristic-baseline.json` (`"debt": { ... }`):
 *
 * - `rejectedSyntacticTags`: `@syntactic-regex` tags the shared grammar (`syntactic-tag.mts`) rejects. The BL scan
 *   still honours them (the hard-fenced kernel tags await retagging), so this cap is what keeps the backlog from
 *   growing: a new free-text tag fails the ratchet instead of silently exempting a heuristic.
 * - `V2_map_entries` .. `V5_inline_probed_array`, `lookup_record`: the counted vocabulary sources of
 *   `bl-vocabulary-source.mts` beyond the ratcheted `V1_frozen_list` (= `wordlistSets`).
 *
 * Totals only, over the whole scan root. A baseline written before this section existed decodes as `untracked`: the
 * debt caps bootstrap on its next `--write-baseline` (one time), and a `tracked` baseline may never fall back to
 * `untracked` (dropping the section is a raise, `blDebtRaised`).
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

export type BlDebtAllowance =
  | { readonly kind: 'tracked'; readonly totals: BlDebtTotals }
  /** The baseline predates the `debt` section: no allowance to compare against yet (one-time bootstrap). */
  | { readonly kind: 'untracked' }

export const UNTRACKED_BL_DEBT: BlDebtAllowance = Object.freeze({ kind: 'untracked' })

/** Debt totals of one scan (every file's rejected tags and counted V2..V5 / lookup_record sources). */
export function blDebtOfScan(files: readonly BlFileScan[]): BlDebtAllowance {
  const totals: Record<BlDebtMetric, number> = {
    rejectedSyntacticTags: 0,
    V2_map_entries: 0,
    V3_split_literal: 0,
    V4_probed_binding: 0,
    V5_inline_probed_array: 0,
    lookup_record: 0,
  }
  for (const f of files) {
    for (const e of f.exemptions)
      if (e.kind === 'rejected_syntactic_tag') totals.rejectedSyntacticTags += 1
    totals.V2_map_entries += f.vocabulary.V2_map_entries
    totals.V3_split_literal += f.vocabulary.V3_split_literal
    totals.V4_probed_binding += f.vocabulary.V4_probed_binding
    totals.V5_inline_probed_array += f.vocabulary.V5_inline_probed_array
    totals.lookup_record += f.vocabulary.lookup_record
  }
  return { kind: 'tracked', totals }
}

const fmtDelta = (n: number) => (n > 0 ? `+${n}` : `${n}`)

/**
 * Scan verdict lines: `growth` = one line per debt metric above its allowance; `shrunk` = metrics below it. An
 * `untracked` side judges nothing (bootstrap).
 */
export function compareBlDebt(
  allowance: BlDebtAllowance,
  current: BlDebtAllowance,
  rootLabel: string,
): { growth: string[]; shrunk: string[] } {
  const growth: string[] = []
  const shrunk: string[] = []
  if (allowance.kind === 'untracked' || current.kind === 'untracked') return { growth, shrunk }
  for (const metric of BL_DEBT_METRICS) {
    const was = allowance.totals[metric]
    const now = current.totals[metric]
    if (now > was)
      growth.push(`${rootLabel} debt ${metric}: ${was} -> ${now} (${fmtDelta(now - was)})`)
    else if (now < was) shrunk.push(`debt ${metric}: ${fmtDelta(now - was)}`)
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

/**
 * Base-ref check: reasons the candidate's committed debt allowance sits above the base ref's. A base without the
 * section is the one-time bootstrap (nothing to compare); a candidate that drops a tracked section is a raise.
 */
export function blDebtRaised(base: BlDebtAllowance, candidate: BlDebtAllowance): string[] {
  if (base.kind === 'untracked') return []
  if (candidate.kind === 'untracked')
    return [
      'debt section dropped: the base ref tracks rejectedSyntacticTags / V2..V5 / lookup_record totals',
    ]
  return BL_DEBT_METRICS.flatMap(m =>
    candidate.totals[m] > base.totals[m]
      ? [`debt ${m} ${base.totals[m]} -> ${candidate.totals[m]}`]
      : [],
  )
}

const isCount = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0

/** Strict decode of the optional `debt` member: absent = `untracked`; present = all metrics, counts only. */
export function decodeBlDebt(
  raw: unknown,
):
  | { readonly kind: 'ok'; readonly debt: BlDebtAllowance }
  | { readonly kind: 'invalid'; readonly why: string } {
  if (raw === undefined) return { kind: 'ok', debt: UNTRACKED_BL_DEBT }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    return { kind: 'invalid', why: 'debt: expected { <metric>: count }' }
  const rec = raw as Record<string, unknown>
  const extra = Object.keys(rec).filter(k => !(BL_DEBT_METRICS as readonly string[]).includes(k))
  if (extra.length > 0)
    return { kind: 'invalid', why: `debt: unknown metric(s) ${extra.join(', ')}` }
  const totals = {} as Record<BlDebtMetric, number>
  for (const m of BL_DEBT_METRICS) {
    const v = rec[m]
    if (!isCount(v)) return { kind: 'invalid', why: `debt.${m}: expected a count` }
    totals[m] = v
  }
  return { kind: 'ok', debt: { kind: 'tracked', totals } }
}

/** The `"debt": { ... },` member (one metric per line), or nothing for an `untracked` baseline. */
export function formatBlDebtLines(debt: BlDebtAllowance, indent: string): string[] {
  switch (debt.kind) {
    case 'untracked':
      return []
    case 'tracked': {
      const last = BL_DEBT_METRICS.length - 1
      const body = BL_DEBT_METRICS.map(
        (m, i) => `${indent}  "${m}": ${debt.totals[m]}${i === last ? '' : ','}`,
      )
      return [`${indent}"debt": {`, ...body, `${indent}},`]
    }
    default: {
      const never: never = debt
      throw new Error(`unhandled BlDebtAllowance ${JSON.stringify(never)}`)
    }
  }
}
