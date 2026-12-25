import { classifyDerivedNeedleValue } from './derived-needle-gate.ts'
import { indexedDbRecords } from './indexeddb-records.ts'
import type { PlaywrightIndexedDb } from './vault-types.ts'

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
