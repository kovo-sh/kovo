/**
 * Coverage-loop funnel ledger: secret-free Stage-0 recall-funnel persistence for gap analysis.
 *
 * `static_surface_rows`: one row per route IR record / compiled sink hypothesis of the run's static surface, keyed by
 * hashed `sink_key` / `line_key` (`discovery/audit/sink-digest.ts`) plus structural metadata.
 *
 * Zero source text, code slices, HTTP bodies, or secrets: every column is a hash, an enum, a count, or a structural
 * route / file coordinate. The table is additive and lazy (`CREATE TABLE IF NOT EXISTS` on first write, like
 * `evidence_pins` / `nonces`), cascade with their run, and are column-verified at store open when present
 * (`verifyStoreSchema`). Rows past the workload-scaled `resolveFunnelLedgerRowCap` are counted, never silently lost.
 */
import type { DatabaseSync } from 'node:sqlite'
import { resolveFunnelLedgerRowCap } from '../../core/budgets/run-safety-budgets-storage.ts'
import { attempt, stageFailureTelemetry } from '../../core/result/stage-result.ts'

export type StaticSurfaceRowKind = 'route' | 'sink_hypothesis'

/** One Stage-0 static-surface row (structural metadata + hashed keys only). */
export interface StaticSurfaceRow {
  readonly sinkKey: string
  readonly lineKey: string
  readonly rowKind: StaticSurfaceRowKind
  readonly family: string | null
  readonly method: string | null
  readonly pathTemplate: string | null
  /** Route IR `opKey` (`route`) or compiled hypothesis id (`sink_hypothesis`). */
  readonly opId: string
  readonly operationKey: string | null
  readonly sinkFile: string
  readonly sinkLine: number
  /** The producing stage hit a ceiling, or the enclosing symbol is unresolved (clipped source index). */
  readonly truncated: boolean
}

/** Projected static surface: rows + counts-and-digest summary (hashed keys only) for telemetry. */
export interface StaticSurfaceIndex {
  readonly rows: readonly StaticSurfaceRow[]
  readonly digest: {
    readonly routeRows: number
    readonly sinkRows: number
    readonly distinctSinkKeys: number
    readonly distinctLineKeys: number
    /** Order-independent SHA-256 over the sorted distinct sink keys. */
    readonly sinkKeySetDigest: string
    readonly byFamily: Readonly<Record<string, number>>
    readonly stageTruncatedRows: number
  }
}

/** Outcome of one capped ledger write (structured truncation telemetry). */
export interface FunnelLedgerWrite {
  /** Rows SQLite actually changed (`changes`), never the attempted count. */
  readonly persisted: number
  /** Kept rows whose primary key repeated an earlier row of the same batch (ignored / overwritten, never silent). */
  readonly collisions: number
  readonly dropped: number
  readonly rowCap: number
  readonly truncated: boolean
}

/** Column sets of the lazy funnel tables (fail-closed drift check in `verifyStoreSchema` when the table exists). */
export const FUNNEL_LEDGER_TABLE_COLUMNS: Readonly<Record<string, readonly string[]>> = {
  static_surface_rows: [
    'run_id',
    'sink_key',
    'line_key',
    'row_kind',
    'family',
    'method',
    'path_template',
    'op_id',
    'operation_key',
    'sink_file',
    'sink_line',
    'truncated',
  ],
}

/** Create the funnel table (idempotent, additive). */
function initRunFunnelLedgerSchema(client: DatabaseSync): void {
  client.exec(`
    CREATE TABLE IF NOT EXISTS static_surface_rows (
      run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
      sink_key TEXT NOT NULL,
      line_key TEXT NOT NULL,
      row_kind TEXT NOT NULL CHECK (row_kind IN ('route', 'sink_hypothesis')),
      family TEXT,
      method TEXT,
      path_template TEXT,
      op_id TEXT NOT NULL,
      operation_key TEXT,
      sink_file TEXT NOT NULL,
      sink_line INTEGER NOT NULL,
      truncated INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (run_id, row_kind, op_id, line_key)
    );
    CREATE INDEX IF NOT EXISTS static_surface_rows_sink ON static_surface_rows (run_id, sink_key);
  `)
}

/** SQLite adapter for the run-scoped funnel tables. */
export class RunFunnelLedgerRepository {
  readonly client: DatabaseSync
  private schemaReady = false

  constructor(client: DatabaseSync) {
    this.client = client
  }

  private ensureSchema(): void {
    if (this.schemaReady) return
    initRunFunnelLedgerSchema(this.client)
    this.schemaReady = true
  }

  /** One savepoint per write so a mid-batch failure leaves the run's previous rows intact. */
  private inSavepoint<T>(fn: () => T): T {
    this.client.exec('SAVEPOINT run_funnel_ledger')
    try {
      const out = fn()
      this.client.exec('RELEASE run_funnel_ledger')
      return out
    } catch (error) {
      this.client.exec('ROLLBACK TO run_funnel_ledger; RELEASE run_funnel_ledger')
      throw error
    }
  }

  /** Replace the run's Stage-0 rows (idempotent re-persist); rows past the workload-scaled cap are counted. */
  replaceStaticSurfaceRows(runId: string, rows: readonly StaticSurfaceRow[]): FunnelLedgerWrite {
    this.ensureSchema()
    const rowCap = resolveFunnelLedgerRowCap(rows.length)
    const kept = rows.length > rowCap ? rows.slice(0, rowCap) : rows
    const persisted = this.inSavepoint(() => {
      this.client.prepare('DELETE FROM static_surface_rows WHERE run_id = ?').run(runId)
      const insert = this.client.prepare(
        `INSERT OR IGNORE INTO static_surface_rows (run_id, sink_key, line_key, row_kind, family, method,
           path_template, op_id, operation_key, sink_file, sink_line, truncated)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      let n = 0
      for (const r of kept) {
        const info = insert.run(
          runId,
          r.sinkKey,
          r.lineKey,
          r.rowKind,
          r.family,
          r.method,
          r.pathTemplate,
          r.opId,
          r.operationKey,
          r.sinkFile,
          r.sinkLine,
          r.truncated ? 1 : 0,
        )
        n += Number(info.changes ?? 0)
      }
      return n
    })
    const dropped = rows.length - kept.length
    // The run's rows were cleared first, so every ignored insert is an intra-batch primary-key collision.
    return {
      persisted,
      collisions: kept.length - persisted,
      dropped,
      rowCap,
      truncated: dropped > 0,
    }
  }
}

export type FunnelLedgerEmit = (
  kind: string,
  message: string,
  detail: Record<string, unknown>,
) => void

/** Write outcome as secret-free telemetry fields: `storage` = `sqlite` | `unavailable` | `failed`. */
export function funnelWriteTelemetry(
  stage: string,
  write: () => FunnelLedgerWrite | null,
): Record<string, unknown> {
  const res = attempt(stage, write)
  if (res.status === 'fault')
    return {
      storage: 'failed',
      persisted: 0,
      collisions: 0,
      truncated: false,
      ...stageFailureTelemetry(res),
    }
  const out = res.value
  return out
    ? { storage: 'sqlite', ...out }
    : { storage: 'unavailable', persisted: 0, collisions: 0, truncated: false }
}

/**
 * Persist the projected Stage-0 index and emit `session.static_surface.index_persisted` (row counts, cap, truncation)
 * plus `session.sink_compiler.digest` (hashed-key digest + counts). No paths, routes, or source in either event.
 */
function persistStaticSurfaceIndex(
  ledger: RunFunnelLedgerRepository | null,
  runId: string,
  index: StaticSurfaceIndex,
  emit: FunnelLedgerEmit,
): void {
  const write = funnelWriteTelemetry('session.static_surface.index', () =>
    ledger ? ledger.replaceStaticSurfaceRows(runId, index.rows) : null,
  )
  const { routeRows, sinkRows, stageTruncatedRows } = index.digest
  emit(
    'session.static_surface.index_persisted',
    `${index.rows.length} static surface rows indexed`,
    { rows: index.rows.length, routeRows, sinkRows, stageTruncatedRows, ...write },
  )
  emit('session.sink_compiler.digest', `${index.digest.distinctSinkKeys} distinct sink keys`, {
    ...index.digest,
    byFamily: { ...index.digest.byFamily },
    truncated: write.truncated === true || stageTruncatedRows > 0,
  })
}

export interface RunFunnelLedgerBinding {
  /** Persist the run's projected Stage-0 index (`persistStaticSurfaceIndex`); a no-op once released. */
  persistStaticSurface(index: StaticSurfaceIndex, emit: FunnelLedgerEmit): void
  /** Detach (idempotent): later persists write nothing. Called by the run session's surface release. */
  release(): void
}

/** Bind the run's funnel ledger for the life of its run session. */
export function bindRunFunnelLedger(
  runId: string,
  storage: { readonly client?: DatabaseSync },
): RunFunnelLedgerBinding {
  let ledger = storage.client ? new RunFunnelLedgerRepository(storage.client) : null
  return {
    persistStaticSurface: (index, emit) => persistStaticSurfaceIndex(ledger, runId, index, emit),
    release: () => {
      ledger = null
    },
  }
}
