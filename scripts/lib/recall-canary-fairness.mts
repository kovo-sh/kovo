/**
 * recall-canary-fairness — certification of a recall-canary race scorecard, read from the foundry arena-cluster
 * scorecard (`race.json`: `{ verdict, reason, violations[], records[] }`, written by `buildUnifiedScorecard`).
 *
 * Cell identity (`scheduledCanaryCells` + `bindScheduledRecords`): every scored record is bound to its exact
 * scheduled `(engine, target, role)` cell. A record naming an unscheduled identity (foreign engine, foreign twin
 * substitution, role swap) is `foreign_cell`; a second terminal record for one cell is `duplicate_cell`; a scorecard
 * without `records[]` is `cell_binding_unavailable`. Every one is a certification failure, never a silent drop.
 * `engineRowsFromCells` scores ONLY the bound cells and keeps one per-cell row (in schedule order) carrying that
 * cell's own stop reason and host prove counter, so multi-cell runs never smear telemetry across cells.
 *
 *   - `scorecard`: the race's own verdict / reason, every fairness violation, the distinct violation codes (in
 *     first-seen order), and one secret-free liveness cell per record. A raw redirect `Location` URL is never
 *     copied: a cell only carries `redirected: true`.
 *   - `unavailable`: the scorecard has no `violations[]` (or a violation without a string `code`). Fails closed:
 *     a missing violation list never reads as "no fairness violations".
 *
 * `fairnessGateFailures` turns every violation with a blocking code (liveness lost, premature non-budget stop,
 * failed vuln/twin cell, cohort asymmetry) into a `fairness_violation` canary gate failure. Fairness is mandatory:
 * an absent or `unavailable` block is one `fairness_unavailable` failure (an unverified race is INCONCLUSIVE).
 *
 * Real TypeScript (`.mts`), run natively by Node's type stripping: no enums, no parameter properties.
 */

import { parseCellResultV1 } from './harness-contracts.mts'

export interface CanaryFairnessViolation {
  readonly code: string
  readonly engineId: string | null
  readonly target: string | null
  readonly host: string | null
  readonly detail: string | null
}

/** Post-race target liveness of one cell; the probed redirect URL is redacted to a flag. */
export interface CanaryCellLiveness {
  readonly ok: boolean | null
  readonly code: string | null
  readonly reason: string | null
  readonly redirected: boolean
}

export interface CanaryFairnessCell {
  readonly engineId: string | null
  readonly target: string | null
  readonly role: string | null
  readonly host: string | null
  readonly failed: boolean
  readonly infra: string | null
  readonly liveness: CanaryCellLiveness | null
}

export type CanaryFairness =
  | {
      readonly kind: 'scorecard'
      readonly verdict: string | null
      readonly reason: string | null
      readonly codes: readonly string[]
      readonly violations: readonly CanaryFairnessViolation[]
      readonly cells: readonly CanaryFairnessCell[]
    }
  | { readonly kind: 'unavailable'; readonly reason: 'race_scorecard_missing_violations' }

type Doc = Readonly<Record<string, unknown>>

const isDoc = (v: unknown): v is Doc => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)

function violationOf(v: unknown): CanaryFairnessViolation | null {
  if (!isDoc(v) || typeof v.code !== 'string') return null
  return {
    code: v.code,
    engineId: str(v.engineId),
    target: str(v.target),
    host: str(v.host),
    detail: str(v.detail),
  }
}

function livenessOf(v: unknown): CanaryCellLiveness | null {
  if (!isDoc(v)) return null
  return {
    ok: typeof v.ok === 'boolean' ? v.ok : null,
    code: str(v.code),
    reason: str(v.reason),
    redirected: typeof v.redirect === 'string' && v.redirect.length > 0,
  }
}

function cellOf(r: unknown): CanaryFairnessCell {
  const d = isDoc(r) ? r : {}
  return {
    engineId: str(d.engineId),
    target: str(d.target),
    role: str(d.role),
    host: str(d.host),
    failed: d.failed === true,
    infra: str(d.infra),
    liveness: livenessOf(d.liveness),
  }
}

/** Pure: the canary fairness block of a parsed `race.json` scorecard (never copies a raw redirect URL). */
export function canaryFairnessFromRace(raceDoc: unknown): CanaryFairness {
  const unavailable = { kind: 'unavailable', reason: 'race_scorecard_missing_violations' } as const
  if (!isDoc(raceDoc) || !Array.isArray(raceDoc.violations) || !Array.isArray(raceDoc.records))
    return unavailable
  const violations: CanaryFairnessViolation[] = []
  for (const raw of raceDoc.violations) {
    const v = violationOf(raw)
    if (v === null) return unavailable
    violations.push(v)
  }
  const records: readonly unknown[] = raceDoc.records
  return {
    kind: 'scorecard',
    verdict: str(raceDoc.verdict),
    reason: str(raceDoc.reason),
    codes: [...new Set(violations.map(v => v.code))],
    violations,
    cells: records.map(cellOf),
  }
}

/** Race fairness codes that make a canary inconclusive: a broken or unfair race can never read as PASS. */
const BLOCKING_FAIRNESS_CODES: ReadonlySet<string> = new Set([
  'TARGET_LIVENESS_LOST',
  'PREMATURE_NON_BUDGET_STOP',
  'TWIN_CELL_FAILED',
  'VULN_CELL_FAILED',
  'COHORT_ASYMMETRY',
])

export interface CanaryGateFailure {
  readonly engine: string | null
  readonly reason: string
  readonly detail: string
}

/**
 * Pure: one `fairness_violation` gate failure per scorecard violation carrying a blocking code (attributed to its
 * engine). Fairness is mandatory: an absent block or an `unavailable` one is a single `fairness_unavailable` failure.
 */
export function fairnessGateFailures(
  fairness: CanaryFairness | null | undefined,
): readonly CanaryGateFailure[] {
  if (fairness == null)
    return [{ engine: null, reason: 'fairness_unavailable', detail: 'no race fairness block' }]
  if (fairness.kind === 'unavailable')
    return [{ engine: null, reason: 'fairness_unavailable', detail: fairness.reason }]
  return fairness.violations
    .filter(v => BLOCKING_FAIRNESS_CODES.has(v.code))
    .map(v => ({
      engine: v.engineId,
      reason: 'fairness_violation',
      detail: [v.code, v.target && `target=${v.target}`, v.host && `host=${v.host}`, v.detail]
        .filter(Boolean)
        .join(' '),
    }))
}

// ---------------------------------------------------------------------------------------------------------------
// Scheduled cell identity: (engine, target, role) binding of every scorecard record
// ---------------------------------------------------------------------------------------------------------------

export type CanaryCellRole = 'vuln' | 'twin'

export interface ScheduledCanaryCell {
  readonly engine: string
  readonly target: string
  readonly role: CanaryCellRole
}

export interface BoundCanaryCell extends ScheduledCanaryCell {
  /** The ONE terminal scorecard record for this cell, or null when the race never reported it. */
  readonly record: Doc | null
}

export interface CanaryCellBinding {
  readonly cells: readonly BoundCanaryCell[]
  readonly failures: readonly CanaryGateFailure[]
}

/** Pure: the canary's scheduled cells, engine-major in plan order: `<engine> x [target (vuln), twin?]`. */
export function scheduledCanaryCells(plan: {
  readonly engines: readonly string[]
  readonly target: string
  readonly twin: string | null
}): readonly ScheduledCanaryCell[] {
  return plan.engines.flatMap(engine => [
    { engine, target: plan.target, role: 'vuln' as const },
    ...(plan.twin === null ? [] : [{ engine, target: plan.twin, role: 'twin' as const }]),
  ])
}

const cellKey = (engine: unknown, target: unknown) => JSON.stringify([engine, target])

/**
 * Pure: bind every scorecard record to its exact scheduled `(engine, target, role)` cell. Unscheduled identities
 * (`foreign_cell`: wrong engine, substituted twin, swapped role, missing ids) and second records for one cell
 * (`duplicate_cell`) are certification failures and never feed a row; no `records[]` => `cell_binding_unavailable`.
 */
export function bindScheduledRecords(
  raceDoc: unknown,
  schedule: readonly ScheduledCanaryCell[],
): CanaryCellBinding {
  const records = isDoc(raceDoc) ? raceDoc.records : undefined
  if (!Array.isArray(records))
    return {
      cells: schedule.map(c => ({ ...c, record: null })),
      failures: [
        { engine: null, reason: 'cell_binding_unavailable', detail: 'scorecard has no records[]' },
      ],
    }
  const slots = new Map(
    schedule.map(c => [cellKey(c.engine, c.target), { cell: c, records: [] as Doc[] }]),
  )
  const failures: CanaryGateFailure[] = []
  for (const raw of records) {
    const d = isDoc(raw) ? raw : {}
    const engine = str(d.engineId)
    const target = str(d.target)
    const slot = slots.get(cellKey(engine, target))
    const id = `engine=${engine ?? '?'} target=${target ?? '?'} role=${str(d.role) ?? '?'}`
    if (slot === undefined || d.role !== slot.cell.role) {
      failures.push({ engine, reason: 'foreign_cell', detail: `unscheduled cell ${id}` })
      continue
    }
    slot.records.push(d)
    if (slot.records.length === 2)
      failures.push({ engine, reason: 'duplicate_cell', detail: `more than one record for ${id}` })
  }
  const cells = [...slots.values()].map(({ cell, records: mine }) => ({
    ...cell,
    record: mine.length === 1 ? mine[0]! : null,
  }))
  return { cells, failures }
}

const countOrNull = (v: unknown): number | null =>
  Number.isInteger(v) && (v as number) >= 0 ? (v as number) : null

/** Host `kernel.prove_calls` from one cell result (`kernel.prove_calls`, `proveCalls`, counters/telemetry), or null. */
export function cellProveCalls(res: unknown): number | null {
  const d = isDoc(res) ? res : {}
  const sub = (k: string): Doc => (isDoc(d[k]) ? (d[k] as Doc) : {})
  for (const v of [
    sub('kernel').prove_calls,
    d.proveCalls,
    sub('counters')['kernel.prove_calls'],
    sub('telemetry').proveCalls,
  ]) {
    const n = countOrNull(v)
    if (n !== null) return n
  }
  return null
}

/** One scheduled cell's own outcome: never summed with another cell's stop reason or prove counter. */
export interface CanaryCellRow {
  readonly target: string
  readonly role: CanaryCellRole
  /** `scored` = one valid record; `invalid` = one malformed / failed record; `missing` = none or rejected duplicates. */
  readonly status: 'scored' | 'invalid' | 'missing'
  readonly invalidReason: string | null
  readonly confirmed: number | null
  readonly spendUsd: number | null
  readonly stopReason: string | null
  readonly proveCalls: number | null
}

export interface CanaryEngineRow {
  readonly engine: string
  readonly confirmed: number
  readonly twinFp: number
  readonly spendUsd: number
  readonly vulnRan: boolean
  readonly twinRan: boolean
  readonly cellErrors: number
  readonly cellProveCalls: number | null
  readonly cells: readonly CanaryCellRow[]
}

function stopReasonOf(res: Doc): string | null {
  const t = isDoc(res.telemetry) ? res.telemetry : {}
  return str(res.stopReason) ?? str(t.stopReason)
}

function cellRowOf(c: BoundCanaryCell): CanaryCellRow {
  const base = { target: c.target, role: c.role }
  if (c.record === null)
    return {
      ...base,
      status: 'missing',
      invalidReason: null,
      confirmed: null,
      spendUsd: null,
      stopReason: null,
      proveCalls: null,
    }
  const res = isDoc(c.record.result) ? c.record.result : {}
  const parsed = parseCellResultV1({ ...c.record, role: c.role === 'vuln' ? 'app' : 'twin' })
  const telemetry = { stopReason: stopReasonOf(res), proveCalls: cellProveCalls(res) }
  if (!parsed.ok)
    return {
      ...base,
      status: 'invalid',
      invalidReason: parsed.reason,
      confirmed: null,
      spendUsd: null,
      ...telemetry,
    }
  const { confirmedCount, spendUsd } = parsed.value
  return {
    ...base,
    status: 'scored',
    invalidReason: null,
    confirmed: confirmedCount,
    spendUsd,
    ...telemetry,
  }
}

/**
 * Pure: per-engine confirmed / twin FP / spend / invalid cells over the BOUND cells only (one record per scheduled
 * cell), plus `cellProveCalls` (summed host counter, null unless every scored cell reported one) and the ordered
 * per-cell rows.
 */
export function engineRowsFromCells(
  cells: readonly BoundCanaryCell[],
  engines: readonly string[],
): readonly CanaryEngineRow[] {
  return engines.map(engine => {
    const mine = cells.filter(c => c.engine === engine).map(cellRowOf)
    const scored = mine.filter(c => c.status === 'scored')
    const sum = (xs: readonly CanaryCellRow[], f: (c: CanaryCellRow) => number | null) =>
      xs.reduce((n, c) => n + (f(c) ?? 0), 0)
    const vuln = scored.filter(c => c.role === 'vuln')
    const twin = scored.filter(c => c.role === 'twin')
    const counted = scored.filter(c => c.proveCalls !== null)
    return {
      engine,
      confirmed: sum(vuln, c => c.confirmed),
      twinFp: sum(twin, c => c.confirmed),
      spendUsd: Math.round(sum(scored, c => c.spendUsd) * 1e4) / 1e4,
      vulnRan: vuln.length > 0,
      twinRan: twin.length > 0,
      cellErrors: mine.filter(c => c.status === 'invalid').length,
      // Host counter is authoritative only when every scored cell reported it; else the transcript count stands.
      cellProveCalls:
        scored.length > 0 && counted.length === scored.length
          ? sum(counted, c => c.proveCalls)
          : null,
      cells: mine,
    }
  })
}
