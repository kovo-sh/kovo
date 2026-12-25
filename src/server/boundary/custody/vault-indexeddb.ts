import { classifyDerivedNeedleValue } from './derived-needle-gate.ts'
import type { PlaywrightIndexedDb } from './vault-types.ts'

const isRecord = (value: unknown): value is Readonly<Record<string, unknown>> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

/**
 * The IndexedDB databases of one `storageState` origin, kept verbatim: Playwright owns the snapshot format and
 * validates it when it restores a context. Anything but a list of database objects is rejected, never dropped.
 */
export function normalizeOriginIndexedDb(
  raw: unknown,
  origin: string,
): readonly PlaywrightIndexedDb[] {
  if (raw === undefined || raw === null) return []
  if (!Array.isArray(raw) || !raw.every(isRecord))
    throw new Error(`storageState indexedDB for ${origin} must be an array of database objects.`)
  return raw
}

/**
 * Values of an IndexedDB snapshot to consider for redaction. A record that is itself a string is judged like a
 * `localStorage` value; inside a structured record only JWTs are taken, since an offline cache also holds ordinary app
 * data (row ids, names) that must stay readable in evidence.
 */
export function indexedDbSecretCandidates(databases: readonly PlaywrightIndexedDb[]): string[] {
  const out = new Set<string>()
  const pending: unknown[] = []
  for (const database of databases) {
    for (const store of Array.isArray(database.stores) ? database.stores : []) {
      if (!isRecord(store) || !Array.isArray(store.records)) continue
      for (const record of store.records) {
        if (!isRecord(record)) continue
        if (typeof record.value === 'string') out.add(record.value)
        pending.push(record)
      }
    }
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
