/**
 * Test-side inline read of a self-contained capsule (fixtures, dumps, cassettes): the single production reader
 * `readKernelInputSnapshot` with no `kis_exchanges` backing, collapsed to `snapshot | null` for terse assertions.
 * A `kis-cas/v3` store row needs its run's resolver (`store.readKisExchange`) and is refused here (fail closed).
 */
import {
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
  readKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  KIS_INLINE_ONLY,
  type KisExchangeResolver,
  kisInsertExchangeResolver,
} from '../../src/server/verify/replay/kis-v3-store-codec.ts'
import type { KisExchangeBlob } from '../../src/server/store.ts'

export function parseKernelInputSnapshot(
  json: string,
  exchanges: KisExchangeResolver = KIS_INLINE_ONLY,
): KernelInputSnapshotV1 | null {
  const read = readKernelInputSnapshot(json, exchanges)
  return read.ok ? read.snapshot : null
}

/**
 * Self-contained (`kis-tagged/v1`) JSON of one just-inserted `kis-cas/v3` row, every exchange / subtree reference
 * hydrated from that insert's own blobs (throws when the row does not read back).
 */
export function inlineInsertedSnapshotJson(insert: {
  readonly snapshotJson: string
  readonly exchanges: readonly KisExchangeBlob[]
}): string {
  const read = readKernelInputSnapshot(
    insert.snapshotJson,
    kisInsertExchangeResolver(insert.exchanges),
  )
  if (!read.ok) throw new Error(`kis: inserted row does not read back (${read.reason})`)
  return JSON.stringify(inlineKernelInputSnapshot(read.snapshot))
}
