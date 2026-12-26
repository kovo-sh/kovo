/** The production capsule path without SQLite: sanitize -> `kis-cas/v3` row -> the single reader, plus the stored bytes. */
import type {
  KernelInputSnapshotInsert,
  KernelInputSnapshotRow,
} from '../../../src/server/store.ts'
import {
  readKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../../../src/server/verify/replay/kis-v3-store-codec.ts'

export interface StoredCapsule {
  readonly snapshot: KernelInputSnapshotV1
  /** Every byte the store would hold: the row JSON and its content-addressed bodies. */
  readonly bytes: string
}

/** Persist `captured` and read it back; `rekey` may rewrite the row JSON into an equivalent text before the read. */
export function storeRoundTrip(
  captured: KernelInputSnapshotV1,
  rekey: (rowJson: string) => string = json => json,
): StoredCapsule {
  let insert: KernelInputSnapshotInsert | null = null
  const store = {
    insertKernelInputSnapshot: (row: KernelInputSnapshotInsert): KernelInputSnapshotRow => {
      insert = row
      return { ...row, id: 'kis-law', attemptIndex: 0, createdAt: '2026-12-22T00:00:00Z' }
    },
  }
  const saved = saveKernelInputSnapshot(store, captured, { runId: 'run-law' })
  if (!saved.saved) throw new Error(`capsule not stored: ${saved.reason}`)
  const { snapshotJson, exchanges } = insert! as KernelInputSnapshotInsert
  const read = readKernelInputSnapshot(rekey(snapshotJson), kisInsertExchangeResolver(exchanges))
  if (!read.ok) throw new Error(`stored capsule does not read back: ${read.reason}`)
  return {
    snapshot: read.snapshot,
    bytes: [snapshotJson, ...exchanges.map(e => e.body)].join('\n'),
  }
}
