/**
 * Runtime-contract trip summary of `scripts/kovo-why.ts`: folds the `contract.violation` rows of `events` (one per trip,
 * every severity; `detail` is the `ContractViolation`) into one row per contract. A row that does not parse is counted
 * as `malformed`, never dropped; facts are re-masked by `parseViolation`, so no raw text reaches the report.
 */
import type { DatabaseSync } from 'node:sqlite'
import {
  describeViolation,
  parseViolation,
  type ContractSeverity,
  type ContractViolation,
} from '../../src/server/core/contracts/contract.ts'

const CONTRACT_VIOLATION_KIND = 'contract.violation'

export interface ContractTripRow {
  readonly id: string
  readonly severity: ContractSeverity
  readonly count: number
  /** `<id> (<facts>)` of the first trip. */
  readonly first: string
}

export interface ContractTripSummary {
  readonly trips: number
  readonly malformed: number
  /** Most severe first, then most frequent. */
  readonly rows: readonly ContractTripRow[]
}

const SEVERITY_ORDER: Readonly<Record<ContractSeverity, number>> = {
  soundness: 0,
  hard_abort: 1,
  diagnostic: 2,
}

function violationOfDetail(raw: unknown): ContractViolation | null {
  if (typeof raw !== 'string') return null
  try {
    return parseViolation(JSON.parse(raw))
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
    return null
  }
}

/** Trips of `runId` (every run when absent); a table without the needed columns cannot attribute a trip and has none. */
export function contractTripSummary(db: DatabaseSync, runId?: string): ContractTripSummary {
  const cols = new Set(
    db
      .prepare('PRAGMA table_info(events)')
      .all()
      .map(c => String(c.name)),
  )
  const needed = ['id', 'kind', 'detail', ...(runId === undefined ? [] : ['run_id'])]
  if (!needed.every(c => cols.has(c))) return { trips: 0, malformed: 0, rows: [] }
  const sql = `SELECT detail FROM events WHERE kind = ?${runId === undefined ? '' : ' AND run_id = ?'} ORDER BY id`
  const byContract = new Map<string, ContractTripRow>()
  let trips = 0,
    malformed = 0
  for (const row of db
    .prepare(sql)
    .iterate(CONTRACT_VIOLATION_KIND, ...(runId === undefined ? [] : [runId]))) {
    trips++
    const violation = violationOfDetail(row.detail)
    if (violation === null) {
      malformed++
      continue
    }
    const { id, severity } = violation
    const key = `${severity}|${id}`
    const seen = byContract.get(key)
    byContract.set(key, {
      id,
      severity,
      count: (seen?.count ?? 0) + 1,
      first: seen?.first ?? describeViolation(violation),
    })
  }
  const rows = [...byContract.values()].sort(
    (a, b) =>
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      b.count - a.count ||
      (a.id < b.id ? -1 : 1),
  )
  return { trips, malformed, rows }
}

export function renderContractTrips(s: ContractTripSummary): string[] {
  const malformed = s.malformed > 0 ? `, MALFORMED ${s.malformed}` : ''
  return [
    `RUNTIME CONTRACT TRIPS (${s.trips}${malformed}; count severity contract, facts of the first trip):`,
    ...(s.trips === 0 ? ['  (none recorded)'] : []),
    ...s.rows.map(r => `  ${String(r.count).padStart(6)}  ${r.severity.padEnd(10)}  ${r.first}`),
  ]
}
