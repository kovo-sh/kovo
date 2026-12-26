/**
 * C8-S5 — `evidence_pins` repository + fail-closed GC liveness snapshot.
 *
 * `evidence_pins` is the durable, transactional "this evidence is still in use" contract consulted by
 * every storage GC pass. Pins are keyed `(evidence_id, reason)` so independent holders (an active run,
 * a pending canary promotion, an in-flight export) never release each other's protection. Pins may
 * carry an `expires_at`; expired pins are pruned inside the same snapshot transaction.
 *
 * `collectGcLivenessSnapshot()` replaces the legacy `try { SELECT } catch {}` best-effort liveness
 * scraping in `storage-maintenance.ts`:
 *  - optional tables/columns are detected explicitly via `PRAGMA table_info` (a missing optional
 *    table is a legitimate "nothing to protect"; a missing REQUIRED table is a `schema_missing` fault);
 *  - a SHORT `BEGIN IMMEDIATE` write transaction pins every evidence row of an active run
 *    (`reason = 'active_run'`), releases stale active-run pins, and prunes expired pins; the full-table
 *    liveness scans then run inside ONE read (`BEGIN DEFERRED`) transaction, so they observe a single
 *    consistent WAL snapshot (including the pins just committed) without holding the write lock;
 *  - ANY liveness query error (SQLITE_BUSY after bounded retry, corrupt reference JSON, ...) returns a
 *    `fault` StageResult. Callers MUST then abort GC with zero rows/files deleted.
 *
 * Schema DDL is lazy (first pin write / first snapshot), mirroring `nonces.ts`.
 */
import type { DatabaseSync } from 'node:sqlite'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { attempt, StageError } from '../../core/result/stage-result.ts'
import type { StageResult } from '../../core/result/stage-result.ts'

export const ACTIVE_RUN_PIN_REASON = 'active_run'
const EVIDENCE_PIN_REASON_RE = /^[a-z][a-z0-9_.:-]{0,63}$/

/** Initialize the `evidence_pins` table (idempotent). */
export function initEvidencePinsSchema(client: DatabaseSync): void {
  client.exec(`
    CREATE TABLE IF NOT EXISTS evidence_pins (
      evidence_id TEXT NOT NULL,
      run_id TEXT,
      reason TEXT NOT NULL,
      pinned_at INTEGER NOT NULL,
      expires_at INTEGER,
      PRIMARY KEY (evidence_id, reason)
    );
    CREATE INDEX IF NOT EXISTS evidence_pins_run_idx ON evidence_pins (run_id);
  `)
}

export interface EvidencePinInput {
  evidenceId: string
  reason: string
  runId?: string | null
  /** Absolute expiry (ms since epoch); `null`/omitted pins until explicitly released. */
  expiresAt?: number | null
  now?: number
}

function assertPinReason(reason: string): string {
  const trimmed = reason.trim()
  if (!EVIDENCE_PIN_REASON_RE.test(trimmed)) {
    throw new Error('Evidence pin reason must be a short lowercase identifier.')
  }
  return trimmed
}

/** SQLite adapter for `evidence_pins`. */
export class EvidencePinsRepository {
  readonly client: DatabaseSync
  private schemaReady = false

  constructor(client: DatabaseSync) {
    this.client = client
  }

  ensureSchema(): void {
    if (this.schemaReady) return
    initEvidencePinsSchema(this.client)
    this.schemaReady = true
  }

  /** Whether the table exists yet (reads never create it). */
  tableExists(): boolean {
    return tableColumns(this.client, 'evidence_pins').size > 0
  }

  pin(input: EvidencePinInput): void {
    const evidenceId = input.evidenceId.trim()
    if (!evidenceId) throw new Error('Evidence pin requires an evidence id.')
    const reason = assertPinReason(input.reason)
    this.ensureSchema()
    this.client.prepare(
      `INSERT INTO evidence_pins (evidence_id, run_id, reason, pinned_at, expires_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (evidence_id, reason) DO UPDATE SET run_id = excluded.run_id, expires_at = excluded.expires_at`,
    ).run(evidenceId, input.runId ?? null, reason, input.now ?? Date.now(), input.expiresAt ?? null)
  }

  unpin(evidenceId: string, reason: string): number {
    if (!this.tableExists()) return 0
    const info = this.client.prepare('DELETE FROM evidence_pins WHERE evidence_id = ? AND reason = ?')
      .run(evidenceId.trim(), assertPinReason(reason))
    return Number(info.changes ?? 0)
  }

  /** Pinned (non-expired) evidence ids. Throws on query errors (callers wrap in `attempt`). */
  listPinnedEvidenceIds(now = Date.now()): Set<string> {
    const out = new Set<string>()
    if (!this.tableExists()) return out
    for (const row of this.client.prepare(
      'SELECT DISTINCT evidence_id AS id FROM evidence_pins WHERE expires_at IS NULL OR expires_at > ?',
    ).all(now) as Array<{ id: string | null }>) {
      if (row.id) out.add(row.id)
    }
    return out
  }

  /** Run ids owning at least one non-expired pin. */
  listPinnedRunIds(now = Date.now()): Set<string> {
    const out = new Set<string>()
    if (!this.tableExists()) return out
    for (const row of this.client.prepare(
      'SELECT DISTINCT run_id AS id FROM evidence_pins WHERE run_id IS NOT NULL AND (expires_at IS NULL OR expires_at > ?)',
    ).all(now) as Array<{ id: string | null }>) {
      if (row.id) out.add(row.id)
    }
    return out
  }

  /**
   * Pin every evidence row of `activeRunIds` (`reason = 'active_run'`), release active-run pins of runs
   * that are no longer active, and prune expired pins. Must run inside the caller's write transaction.
   */
  syncActiveRunPins(activeRunIds: ReadonlySet<string>, now: number): { pinned: number; released: number; expired: number } {
    this.ensureSchema()
    const expired = Number(this.client.prepare(
      'DELETE FROM evidence_pins WHERE expires_at IS NOT NULL AND expires_at <= ?',
    ).run(now).changes ?? 0)
    let released = 0
    const stale = this.client.prepare(
      'SELECT DISTINCT run_id AS id FROM evidence_pins WHERE reason = ? AND run_id IS NOT NULL',
    ).all(ACTIVE_RUN_PIN_REASON) as Array<{ id: string }>
    const release = this.client.prepare('DELETE FROM evidence_pins WHERE reason = ? AND run_id = ?')
    for (const row of stale) {
      if (activeRunIds.has(row.id)) continue
      released += Number(release.run(ACTIVE_RUN_PIN_REASON, row.id).changes ?? 0)
    }
    let pinned = 0
    const pinRun = this.client.prepare(
      `INSERT OR IGNORE INTO evidence_pins (evidence_id, run_id, reason, pinned_at, expires_at)
       SELECT id, run_id, ?, ?, NULL FROM evidence WHERE run_id = ?`,
    )
    for (const runId of activeRunIds) {
      pinned += Number(pinRun.run(ACTIVE_RUN_PIN_REASON, now, runId).changes ?? 0)
    }
    return { pinned, released, expired }
  }
}

/** Column names of `table` via `PRAGMA table_info` (empty set when the table does not exist). */
export function tableColumns(client: DatabaseSync, table: string): Set<string> {
  if (!/^[a-z_][a-z0-9_]*$/i.test(table)) throw new Error('Invalid table identifier.')
  const rows = client.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>
  return new Set(rows.map(r => r.name))
}

/** Authoritative DB-side liveness snapshot consumed by the orphan sweeper and TTL purge. */
export interface GcLivenessSnapshot {
  /** Runs in `status = 'running'` plus in-memory active runs. */
  activeRunIds: Set<string>
  /** Active runs + every non-TTL-eligible run (never swept). */
  protectedRunIds: Set<string>
  /** Every run id present in `runs`. */
  liveRunIds: Set<string>
  liveTenantSegments: Set<string>
  liveSessionIds: Set<string>
  /** Sessions owned by protected runs. */
  activeSessionIds: Set<string>
  referencedArtifacts: Set<string>
  referencedBlobs: Set<string>
  /** Non-expired `evidence_pins` evidence ids (always protected). */
  pinnedEvidenceIds: Set<string>
  /** Runs owning at least one non-expired pin (TTL purge skips them). */
  pinnedRunIds: Set<string>
  pins: { pinned: number; released: number; expired: number }
}

export interface GcLivenessOptions {
  /** In-memory active run ids (e.g. `AppRuntime.activeRunIds()`). */
  inMemoryActiveRunIds?: Iterable<string>
  /** Predicate: is a run with `status` eligible for GC (terminal & non-resumable)? */
  isRunEligibleForGc: (status: string) => boolean
  /** Tenant id -> on-disk blob partition segment. */
  tenantSegment: (tenantId: string) => string
  /** Executes `fn` inside ONE `BEGIN IMMEDIATE` write transaction (Store.transaction): active-run pin sync only. */
  inWriteTransaction: <T>(fn: () => T) => T
  /** Executes `fn` inside ONE read (`BEGIN DEFERRED`) transaction: every full-table liveness scan. */
  inReadTransaction: <T>(fn: () => T) => T
  /** Bounded SQLITE_BUSY retry attempts for the whole snapshot transaction. Default 3. */
  maxBusyAttempts?: number
  now?: number
}

const REQUIRED_TABLES = ['runs', 'assignments', 'evidence'] as const
const OPTIONAL_ARTIFACT_COLUMNS = [
  ['broker_exchanges', 'body_artifact_id', 'blob'],
  ['broker_exchanges', 'req_body_artifact_id', 'blob'],
  ['replay_specs', 'proof_artifact_id', 'artifact'],
] as const
/** A JSON column that cites evidence, with the shape its writer stores. */
type EvidenceReferenceColumn =
  | { readonly table: 'findings'; readonly column: 'finding'; readonly shape: 'finding_object' }
  | {
      readonly table: 'retest_runs' | 'facts'
      readonly column: 'evidence_ids'
      readonly shape: 'id_array'
    }
const OPTIONAL_JSON_REFERENCE_COLUMNS: readonly EvidenceReferenceColumn[] = [
  { table: 'findings', column: 'finding', shape: 'finding_object' },
  { table: 'retest_runs', column: 'evidence_ids', shape: 'id_array' },
  { table: 'facts', column: 'evidence_ids', shape: 'id_array' },
]

const idArray = z.array(z.string())
/** A finding without `evidenceIds` cites none; one whose `evidenceIds` is anything but a string list is corrupt. */
const findingObject = z.looseObject({ evidenceIds: idArray.optional() })

function citedIdsOf(parsed: unknown, shape: EvidenceReferenceColumn['shape']): readonly string[] | undefined {
  switch (shape) {
    case 'id_array':
      return idArray.safeParse(parsed).data
    case 'finding_object': {
      const finding = findingObject.safeParse(parsed)
      return finding.success ? (finding.data.evidenceIds ?? []) : undefined
    }
    default:
      return assertNever(shape, 'EvidenceReferenceColumn.shape')
  }
}

/** Fail closed: a reference that does not parse, or has another shape, could be protecting live evidence. */
function extractEvidenceIds(raw: string, { table, column, shape }: EvidenceReferenceColumn): string[] {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    throw new StageError('corrupt_reference', `Corrupt evidence reference JSON in ${table}.`)
  }
  const ids = citedIdsOf(parsed, shape)
  if (ids === undefined)
    throw new StageError('corrupt_reference', `Evidence reference ${table}.${column} is not a valid ${shape}.`)
  return ids.map(id => id.trim()).filter(id => id.length > 0)
}

interface PinSyncPhase {
  /** In-memory active runs plus `status = 'running'` rows observed under the write lock. */
  activeRunIds: Set<string>
  pins: { pinned: number; released: number; expired: number }
}

function assertRequiredTables(cols: (table: string) => Set<string>): void {
  for (const table of REQUIRED_TABLES) {
    if (cols(table).size === 0) throw new StageError('schema_missing', `Required liveness table ${table} is missing.`)
  }
}

/** Write phase: the ONLY liveness writes (pin sync). Indexed lookups only, so the write lock is held briefly. */
function syncPins(client: DatabaseSync, options: GcLivenessOptions, now: number): PinSyncPhase {
  assertRequiredTables(table => tableColumns(client, table))
  const activeRunIds = new Set<string>()
  for (const id of options.inMemoryActiveRunIds ?? []) if (id) activeRunIds.add(id)
  for (const row of client.prepare("SELECT id FROM runs WHERE status = 'running'").all() as Array<{ id: string | null }>) {
    if (row.id) activeRunIds.add(row.id)
  }
  const pins = new EvidencePinsRepository(client).syncActiveRunPins(activeRunIds, now)
  return { activeRunIds, pins }
}

function readSnapshot(client: DatabaseSync, options: GcLivenessOptions, now: number, pinPhase: PinSyncPhase): GcLivenessSnapshot {
  const columns = new Map<string, Set<string>>()
  const cols = (table: string): Set<string> => {
    let found = columns.get(table)
    if (!found) {
      found = tableColumns(client, table)
      columns.set(table, found)
    }
    return found
  }
  assertRequiredTables(cols)

  // A run that started after the pin phase is still protected via `status = 'running'` below.
  const activeRunIds = new Set<string>(pinPhase.activeRunIds)
  const allRunRows = client.prepare('SELECT id, status FROM runs').all() as Array<{ id: string; status: string }>
  const liveRunIds = new Set<string>()
  const protectedRunIds = new Set<string>()
  for (const row of allRunRows) {
    if (!row.id) continue
    liveRunIds.add(row.id)
    if (row.status === 'running') activeRunIds.add(row.id)
    if (!options.isRunEligibleForGc(row.status)) protectedRunIds.add(row.id)
  }
  for (const id of activeRunIds) protectedRunIds.add(id)

  const liveTenantSegments = new Set<string>()
  liveTenantSegments.add('default')
  for (const table of ['projects', 'runs'] as const) {
    if (!cols(table).has('tenant_id')) continue
    for (const row of client.prepare(`SELECT DISTINCT tenant_id AS t FROM ${table}`).all() as Array<{ t: string | null }>) {
      if (row.t) liveTenantSegments.add(options.tenantSegment(row.t))
    }
  }

  const liveSessionIds = new Set<string>()
  if (cols('assignments').has('session_id')) {
    for (const row of client.prepare('SELECT DISTINCT session_id AS sid FROM assignments').all() as Array<{ sid: string | null }>) {
      if (row.sid) liveSessionIds.add(row.sid)
    }
  }
  if (cols('board_members').has('session_id')) {
    for (const row of client.prepare('SELECT DISTINCT session_id AS sid FROM board_members').all() as Array<{ sid: string | null }>) {
      if (row.sid) liveSessionIds.add(row.sid)
    }
  }

  const activeSessionIds = new Set<string>()
  if (protectedRunIds.size > 0 && cols('assignments').has('session_id') && cols('assignments').has('run_id')) {
    const select = client.prepare('SELECT DISTINCT session_id AS sid FROM assignments WHERE run_id = ?')
    for (const runId of protectedRunIds) {
      for (const row of select.all(runId) as Array<{ sid: string | null }>) {
        if (row.sid) activeSessionIds.add(row.sid)
      }
    }
  }

  const referencedArtifacts = new Set<string>()
  const referencedBlobs = new Set<string>()
  for (const row of client.prepare('SELECT id FROM evidence').all() as Array<{ id: string }>) {
    if (row.id) referencedArtifacts.add(row.id)
  }
  for (const [table, column, kind] of OPTIONAL_ARTIFACT_COLUMNS) {
    if (!cols(table).has(column)) continue
    for (const row of client.prepare(
      `SELECT DISTINCT ${column} AS aid FROM ${table} WHERE ${column} IS NOT NULL`,
    ).all() as Array<{ aid: string | null }>) {
      if (!row.aid) continue
      referencedArtifacts.add(row.aid)
      if (kind === 'blob') referencedBlobs.add(row.aid)
    }
  }
  for (const reference of OPTIONAL_JSON_REFERENCE_COLUMNS) {
    const { table, column } = reference
    if (!cols(table).has(column)) continue
    for (const row of client.prepare(`SELECT ${column} AS raw FROM ${table}`).all() as Array<{ raw: string | null }>) {
      if (!row.raw) continue
      for (const id of extractEvidenceIds(row.raw, reference)) referencedArtifacts.add(id)
    }
  }

  const pinsRepo = new EvidencePinsRepository(client)
  const pinnedEvidenceIds = pinsRepo.listPinnedEvidenceIds(now)
  const pinnedRunIds = pinsRepo.listPinnedRunIds(now)
  for (const id of pinnedEvidenceIds) {
    referencedArtifacts.add(id)
    referencedBlobs.add(id)
  }

  return {
    activeRunIds,
    protectedRunIds,
    liveRunIds,
    liveTenantSegments,
    liveSessionIds,
    activeSessionIds,
    referencedArtifacts,
    referencedBlobs,
    pinnedEvidenceIds,
    pinnedRunIds,
    pins: pinPhase.pins,
  }
}

/**
 * Take the authoritative GC liveness snapshot: a short write transaction syncs active-run pins, then ONE read
 * transaction scans every liveness table. Any query error (after a bounded SQLITE_BUSY retry of both phases)
 * yields a `fault`: GC callers MUST delete nothing.
 */
export function collectGcLivenessSnapshot(
  client: DatabaseSync,
  options: GcLivenessOptions,
): StageResult<GcLivenessSnapshot> {
  const now = options.now ?? Date.now()
  return attempt(
    'gc.liveness',
    () => {
      const pinPhase = options.inWriteTransaction(() => syncPins(client, options, now))
      return options.inReadTransaction(() => readSnapshot(client, options, now, pinPhase))
    },
    { maxAttempts: options.maxBusyAttempts ?? 3 },
  )
}
