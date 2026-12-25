import { classifyDerivedNeedleValue } from './derived-needle-gate.ts'
import type { PlaywrightIndexedDb } from './vault-types.ts'

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

/** Every record of an IndexedDB snapshot with its `database.store` path. */
function* indexedDbRecords(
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

/**
 * Values of an IndexedDB snapshot to consider for redaction. A record that is itself a string is judged like a
 * `localStorage` value; inside a structured record only JWTs are taken, since an offline cache also holds ordinary app
 * data (row ids, names) that must stay readable in evidence.
 */
export function indexedDbSecretCandidates(databases: readonly PlaywrightIndexedDb[]): string[] {
  const out = new Set<string>()
  const pending: unknown[] = []
  for (const { record } of indexedDbRecords(databases)) {
    if (typeof record.value === 'string') out.add(record.value)
    pending.push(record)
  }
  while (pending.length) {
    const value = pending.pop()
    if (typeof value === 'string') {
      const verdict = classifyDerivedNeedleValue(value.trim())
      if (verdict.kind !== 'structural' && verdict.basis === 'jwt') out.add(value)
    } else if (value !== null && typeof value === 'object') {
      for (const nested of Object.values(value)) pending.push(nested)
    }
  }
  return [...out]
}
