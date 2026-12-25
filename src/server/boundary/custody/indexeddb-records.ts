/** Reads the records of the IndexedDB snapshot Playwright's `storageState` holds for one origin. */
import type { PlaywrightIndexedDb } from './vault-types.ts'

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

/** Every record of an IndexedDB snapshot with its `database.store` path. */
export function* indexedDbRecords(
  databases: readonly PlaywrightIndexedDb[],
): Generator<{ readonly path: string; readonly record: Readonly<Record<string, unknown>> }> {
  for (const database of databases) {
    for (const store of Array.isArray(database.stores) ? database.stores : []) {
      if (!isRecord(store) || !Array.isArray(store.records)) continue
      const path = `${String(database.name)}.${String(store.name)}`
      for (const record of store.records) if (isRecord(record)) yield { path, record }
    }
  }
}

/**
 * The records as storage entries, named `database.store.key`. Playwright writes a value that is not plain JSON (one
 * holding a `Date`, say) as `valueEncoded` instead of `value`.
 */
export function* indexedDbEntries(
  databases: readonly PlaywrightIndexedDb[],
): Generator<readonly [string, unknown]> {
  for (const { path, record } of indexedDbRecords(databases)) {
    const name = typeof record.key === 'string' ? `${path}.${record.key}` : path
    yield [name, record.value ?? record.valueEncoded]
  }
}
