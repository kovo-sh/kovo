/** The `Store`'s kernel input snapshots (KIS) and the content-addressed `kis_exchanges` bodies they cite. */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import type * as tables from './schema.ts'
import type { DbSession } from './store-session.ts'

export type KernelInputSnapshotRow = typeof tables.kernelInputSnapshots.$inferSelect
/** One c111 W0-B `kis_exchanges` body a `kis-cas/v3` capsule cites by SHA-256 (stored once per run). */
export interface KisExchangeBlob {
  readonly sha256: string
  readonly body: string
}
/** KIS insert input: the store allocates `attemptIndex` (and defaults `id` / `createdAt`); `exchanges` land with it. */
export type KernelInputSnapshotInsert = Omit<
  KernelInputSnapshotRow,
  'id' | 'createdAt' | 'attemptIndex'
> & {
  id?: string
  createdAt?: string
  readonly exchanges: readonly KisExchangeBlob[]
}
/**
 * Pass-scoped reader of one run's `kis_exchanges` bodies: ONE compiled statement, and each body fetched at most once
 * per digest. Rows are content-addressed and immutable, and JS strings are immutable, so every capsule citing a digest
 * shares the one body string (every resolution is still re-digested by `readKernelInputSnapshot`). The owning pass
 * calls `dispose()` when it completes: the cache is released and any later `read` throws (no cross-run leak).
 */
export interface KisExchangeReader {
  readonly read: (sha256: string) => string | null
  readonly dispose: () => void
}

/** Told of each persisted capsule of one run. The sealing transaction may still be open: read the store later. */
export type KernelSnapshotListener = (row: Pick<KernelInputSnapshotRow, 'outcome' | 'opId'>) => void

/** Who watches which run's capsules. A listener that throws is reported and never fails the proof that sealed one. */
export class KernelSnapshotFeed {
  private readonly listeners = new Map<string, Set<KernelSnapshotListener>>()

  /** Returns the unsubscribe (idempotent). */
  observe(runId: string, listener: KernelSnapshotListener): () => void {
    const watching = this.listeners.get(runId) ?? new Set()
    this.listeners.set(runId, watching.add(listener))
    return () => {
      watching.delete(listener)
      if (watching.size === 0 && this.listeners.get(runId) === watching)
        this.listeners.delete(runId)
    }
  }

  published(row: KernelInputSnapshotRow): KernelInputSnapshotRow {
    for (const listener of this.listeners.get(row.runId) ?? [])
      try {
        listener(row)
      } catch (err) {
        process.emitWarning(
          `KIS observer failed (${err instanceof Error ? err.name : typeof err})`,
          { code: 'KOVO_KIS_PERSIST' },
        )
      }
    return row
  }
}

/** The part of `Store` these statements run on: its flushing client and its transaction scope. */
type KernelSnapshotHost = { readonly client: DatabaseSync } & Pick<DbSession, 'transaction'>

/** `attempt_index` is allocated atomically in SQL (per-run `MAX + 1`), so restarts/resumes and concurrent writers never collide. */
/** The capsule and its content-addressed bodies commit together (`INSERT OR IGNORE`: one body row per run digest). */
export function insertStoredKernelInputSnapshot(
  host: KernelSnapshotHost,
  r: KernelInputSnapshotInsert,
): KernelInputSnapshotRow {
  const id = r.id ?? randomUUID(),
    createdAt = r.createdAt ?? new Date().toISOString()
  return host.transaction(
    () => {
      const blob = host.client.prepare(
        'INSERT OR IGNORE INTO kis_exchanges (run_id, sha256, body, created_at) VALUES (?, ?, ?, ?)',
      )
      for (const e of r.exchanges) blob.run(r.runId, e.sha256, e.body, createdAt)
      const out = host.client
        .prepare(
          'INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, ' +
            'reason_code, snapshot_json, created_at) SELECT ?, ?, COALESCE(MAX(attempt_index), -1) + 1, ?, ?, ?, ?, ?, ? ' +
            'FROM kernel_input_snapshots WHERE run_id = ? RETURNING attempt_index AS attemptIndex',
        )
        .get(
          id,
          r.runId,
          r.oracle,
          r.opId,
          r.outcome,
          r.reasonCode,
          r.snapshotJson,
          createdAt,
          r.runId,
        ) as { attemptIndex: number }
      return {
        id,
        runId: r.runId,
        attemptIndex: out.attemptIndex,
        oracle: r.oracle,
        opId: r.opId,
        outcome: r.outcome,
        reasonCode: r.reasonCode,
        snapshotJson: r.snapshotJson,
        createdAt,
      }
    },
    { behavior: 'immediate' },
  )
}

/** One run's `kis_exchanges` body by digest (`null` = absent); the reader re-digests it (never trusted as stored). */
export function readStoredKisExchange(
  host: KernelSnapshotHost,
  runId: string,
  sha256: string,
): string | null {
  const row = host.client
    .prepare('SELECT body FROM kis_exchanges WHERE run_id = ? AND sha256 = ?')
    .get(runId, sha256) as { body: string } | undefined
  return row?.body ?? null
}

/** The pass-scoped memoized form of `readKisExchange` (see `KisExchangeReader`); the caller disposes it. */
export function createStoredKisExchangeReader(
  host: KernelSnapshotHost,
  runId: string,
): KisExchangeReader {
  const select = host.client.prepare(
    'SELECT body FROM kis_exchanges WHERE run_id = ? AND sha256 = ?',
  )
  const bodies = new Map<string, string>()
  let disposed = false
  return {
    read: sha256 => {
      if (disposed) throw new Error('KisExchangeReader used after dispose')
      const cached = bodies.get(sha256)
      if (cached !== undefined) return cached
      const row = select.get(runId, sha256) as { body: string } | undefined
      if (row === undefined) return null
      bodies.set(sha256, row.body)
      return row.body
    },
    dispose: () => {
      disposed = true
      bodies.clear()
    },
  }
}

/** One run's capsules in attempt order, those after attempt `afterAttempt` up to `throughAttempt`; with no `runId`, every run's. */
export function listStoredKernelInputSnapshots(
  host: KernelSnapshotHost,
  runId?: string,
  afterAttempt = -1,
  throughAttempt = Number.MAX_SAFE_INTEGER,
): KernelInputSnapshotRow[] {
  const cols =
    'id, run_id AS runId, attempt_index AS attemptIndex, oracle, op_id AS opId, outcome, reason_code AS reasonCode, ' +
    'snapshot_json AS snapshotJson, created_at AS createdAt FROM kernel_input_snapshots'
  const q =
    runId === undefined
      ? host.client.prepare(`SELECT ${cols} ORDER BY run_id, attempt_index`)
      : host.client.prepare(
          `SELECT ${cols} WHERE run_id = ? AND attempt_index > ? AND attempt_index <= ? ORDER BY attempt_index`,
        )
  return (
    runId === undefined ? q.all() : q.all(runId, afterAttempt, throughAttempt)
  ) as KernelInputSnapshotRow[]
}
