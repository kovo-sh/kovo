/**
 * Pure in-memory `NonceLedgerPersistence` port for nonce-ledger kernel tests.
 *
 * Records every write call (zero DB / filesystem I/O) so tests can assert cited-only persistence,
 * re-verify cited stamps on a fresh `NonceLedger` over the same port (simulated restart), and tamper
 * persisted payloads to pin digest fail-closed behavior.
 */
import type {
  NonceLedgerPersistence,
  PersistedNonceStampRecord,
} from '../../src/server/nonce-ledger.ts'

export class InMemoryNonceStore implements NonceLedgerPersistence {
  readonly keys = new Map<string, { keyHex: string; createdAtMs: number }>()
  readonly stamps = new Map<string, PersistedNonceStampRecord>()
  readonly calls: string[] = []

  saveRunKeyIfAbsent(runId: string, keyHex: string, createdAtMs: number): void {
    this.calls.push(`saveRunKeyIfAbsent:${runId}`)
    if (!this.keys.has(runId)) this.keys.set(runId, { keyHex, createdAtMs })
  }

  loadRunKey(runId: string): string | null {
    return this.keys.get(runId)?.keyHex ?? null
  }

  saveCitedStamp(record: PersistedNonceStampRecord): void {
    this.calls.push(`saveCitedStamp:${record.stamp.stampId}`)
    this.stamps.set(record.stamp.stampId, record)
  }

  loadCitedStamp(stampId: string): PersistedNonceStampRecord | null {
    return this.stamps.get(stampId) ?? null
  }

  listCitedStampsForRun(runId: string): readonly PersistedNonceStampRecord[] {
    return [...this.stamps.values()].filter(r => r.stamp.runId === runId)
  }

  deleteRun(runId: string): void {
    this.keys.delete(runId)
    for (const [id, r] of this.stamps) if (r.stamp.runId === runId) this.stamps.delete(id)
  }

  /** Overwrite a persisted stamp's payload JSON in place (simulates at-rest tampering). */
  tamperPayloadJson(stampId: string, payloadJson: string): void {
    const record = this.stamps.get(stampId)
    if (!record) throw new Error(`no persisted stamp ${stampId}`)
    this.stamps.set(stampId, { ...record, payloadJson })
  }
}
