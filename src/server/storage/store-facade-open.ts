/** How `Store` opens a data directory: the exclusive process lock, and the lock-free read-only open. */
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { openReadOnlySqlite } from './sqlite-read-only.ts'
import { assertSqliteJsonSupport, verifyStoreSchema } from './store-facade-schema.ts'
import type { FtsMode, MigrationRunReport } from './store-session.ts'

/** Store open mode: `exclusive` holds the data dir's process lock; `read_only` takes no lock and writes nothing. */
export type StoreProcessLock =
  | { readonly kind: 'exclusive'; readonly db: DatabaseSync }
  | { readonly kind: 'read_only' }

export function acquireProcessLock(directory: string): StoreProcessLock {
  const db = new DatabaseSync(join(directory, 'process-lock.sqlite'))
  try {
    db.exec('BEGIN EXCLUSIVE')
  } catch {
    db.close()
    throw new Error('Another Kovo server is using this data directory.')
  }
  return { kind: 'exclusive', db }
}

export function releaseProcessLock(lock: StoreProcessLock): void {
  if (lock.kind === 'read_only') return
  try {
    lock.db.exec('ROLLBACK')
  } catch {
    /* the lock transaction may already be gone */
  }
  try {
    lock.db.close()
  } catch {
    /* teardown is best-effort */
  }
}

/**
 * Read-only open: no mkdir, no process lock, no migrations / FTS DDL / settings writes / recovery.
 * The handle is `immutable=1` when no `-wal` / `-shm` exists, so any write attempt fails with SQLITE_READONLY.
 * A schema that drifts from `schema.ts` (e.g. a DB a newer or older kovo has not migrated) fails closed.
 */
export function openStoreReadOnly(
  path: string,
  ftsMode: FtsMode,
): {
  client: DatabaseSync
  report: MigrationRunReport
  ftsAvailable: boolean
  ftsTableExists: boolean
} {
  const client = openReadOnlySqlite(path)
  try {
    assertSqliteJsonSupport(client)
    verifyStoreSchema(client, 'read_only_snapshot')
    const version = Number(
      (client.prepare('PRAGMA user_version').get() as { user_version?: unknown }).user_version ?? 0,
    )
    const ftsTableExists =
      client
        .prepare(
          "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'broker_exchanges_fts'",
        )
        .get() !== undefined
    return {
      client,
      report: { fromVersion: version, toVersion: version, applied: [] },
      ftsAvailable: ftsTableExists && ftsMode !== 'off',
      ftsTableExists,
    }
  } catch (error) {
    client.close()
    throw error
  }
}
