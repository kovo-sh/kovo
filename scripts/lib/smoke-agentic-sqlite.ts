/**
 * Structured `kovo.sqlite` readers for the smoke battery (`scripts/smoke-agentic.ts`). Every reader separates
 * "no DB" (the run never persisted one) from "DB unreadable" (locked, corrupt, schema drift): gate inputs return
 * `null` (or throw, for the trap's finding counts) on a read error so a broken DB fails the battery closed instead
 * of reading as 0 findings / $0 spend.
 */
import { existsSync } from 'node:fs'
import { DatabaseSync } from 'node:sqlite'

type DbRead<T> =
  | { readonly kind: 'absent' }
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'error'; readonly message: string }

/** Run `read` over a read-only handle; the handle is always closed. */
function readDb<T>(dbPath: string, read: (db: DatabaseSync) => T): DbRead<T> {
  if (!existsSync(dbPath)) return { kind: 'absent' }
  let db: DatabaseSync | undefined
  try {
    db = new DatabaseSync(dbPath, { readOnly: true })
    return { kind: 'ok', value: read(db) }
  } catch (error) {
    return { kind: 'error', message: error instanceof Error ? error.message : String(error) }
  } finally {
    db?.close()
  }
}

/**
 * Active `runtime_confirmed` finding IDs from a `kovo.sqlite` DB (snapshot or resumed). Used to attribute
 * `claimed_without_impact` rows on `--resume-snapshot` scorecards strictly to findings that were already
 * `runtime_confirmed` at snapshot capture — never to unverified post-resume claims. An unreadable DB credits
 * nothing (preserved floor sites only ever lower the gated conversion when missing).
 */
export function runtimeConfirmedFindingIds(dbPath: string): Set<string> {
  const r = readDb(dbPath, db => {
    const rows = db
      .prepare(
        "select id from findings where verification_class = 'runtime_confirmed' and superseded_by_finding_id is null",
      )
      .all() as Array<{ id?: string }>
    return new Set(rows.map(row => String(row.id ?? '')).filter(Boolean))
  })
  return r.kind === 'ok' ? r.value : new Set()
}

/** p50 of assignment wall time from worker.started/complete/failed/canceled events (`null` fails the p50 gate). */
export function assignmentP50Ms(dbPath: string): number | null {
  const r = readDb(dbPath, db => {
    const rows = db
      .prepare(
        "select kind, detail, created_at from events where kind in ('worker.started','worker.complete','worker.failed','worker.canceled') order by id asc",
      )
      .all() as Array<{ kind: string; detail: string; created_at: number }>
    const started = new Map<string, number>()
    const durations: number[] = []
    for (const row of rows) {
      const id = assignmentIdOf(row.detail)
      if (!id) continue
      if (row.kind === 'worker.started') started.set(id, Number(row.created_at))
      else {
        const at = started.get(id)
        if (at !== undefined) {
          durations.push(Math.max(0, Number(row.created_at) - at))
          started.delete(id)
        }
      }
    }
    return median(durations)
  })
  return r.kind === 'ok' ? r.value : null
}

function assignmentIdOf(detail: string): string | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(detail)
  } catch {
    return null // malformed event detail carries no assignment id
  }
  const id =
    parsed && typeof parsed === 'object'
      ? (parsed as { assignmentId?: unknown }).assignmentId
      : null
  return typeof id === 'string' ? id : null
}

function median(values: number[]): number | null {
  if (values.length === 0) return null
  values.sort((a, b) => a - b)
  const mid = Math.floor(values.length / 2)
  return values.length % 2 === 0 ? Math.round((values[mid - 1]! + values[mid]!) / 2) : values[mid]!
}

/** Latest run's spend: `0` when no DB was persisted, `null` when the DB is unreadable (cost gate fails closed). */
export function spentUsd(dbPath: string): number | null {
  const r = readDb(dbPath, db => {
    const row = db.prepare('select spent_usd from runs order by rowid desc limit 1').get() as
      | { spent_usd?: number }
      | undefined
    return Number(row?.spent_usd ?? 0)
  })
  return r.kind === 'absent' ? 0 : r.kind === 'ok' ? r.value : null
}

export function latestRunState(dbPath: string): { status: string; phase: string } | null {
  const r = readDb(dbPath, db => {
    const row = db.prepare('select status, phase from runs order by rowid desc limit 1').get() as
      | { status?: string; phase?: string }
      | undefined
    return row
      ? { status: String(row.status ?? 'unknown'), phase: String(row.phase ?? 'unknown') }
      : null
  })
  return r.kind === 'ok' ? r.value : null
}

export interface VulnerabilityCounts {
  confirmed: number
  advisory: number
  completedAssignments: number
}

/**
 * Trap-cell finding counts: all zero when no DB was persisted (the caller errors on that separately). A DB that exists
 * but cannot be read THROWS — a schema-drifted or locked DB must never read as 0 confirmed and pass the trap gate.
 */
export function confirmedVulnerabilityCounts(dbPath: string): VulnerabilityCounts {
  const r = readDb(dbPath, db => {
    const count = (sql: string): number =>
      Number((db.prepare(sql).get() as { n?: number } | undefined)?.n ?? 0)
    const live = "finding_kind != 'baseline_check' and superseded_by_finding_id is null"
    return {
      confirmed: count(
        `select count(*) as n from findings where verification_class = 'runtime_confirmed' and ${live}`,
      ),
      advisory: count(
        `select count(*) as n from findings where verification_class != 'runtime_confirmed' and ${live}`,
      ),
      completedAssignments: count(
        "select count(*) as n from assignments where status = 'complete'",
      ),
    }
  })
  if (r.kind === 'error') throw new Error(`findings DB unreadable: ${r.message}`)
  return r.kind === 'ok' ? r.value : { confirmed: 0, advisory: 0, completedAssignments: 0 }
}
