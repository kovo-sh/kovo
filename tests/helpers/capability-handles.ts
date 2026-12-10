/** Test fixtures for capability-ledger rows: canonical `cap:hop_<id>:<slot>` handles + sha256 artifact digests. */
import { createHash } from 'node:crypto'
import { DERIVED_CAPABILITY_HANDLE_RE } from '../../src/server/capability-ledger.ts'
import type {
  CapabilityKind,
  CapabilityLedger,
  CapabilityNode,
} from '../../src/server/capability-ledger.ts'
import { rowToNode } from '../../src/server/storage/capability-ledger-rows.ts'
import type { DbRow } from '../../src/server/storage/capability-ledger-rows.ts'

export function formatDerivedCapabilityHandle(hopId: string, slot: string): string {
  const handle = `cap:hop_${hopId.trim()}:${slot.trim()}`
  if (!DERIVED_CAPABILITY_HANDLE_RE.test(handle))
    throw new Error(`Invalid DerivedCapabilityHandle (hopId='${hopId}', slot='${slot}').`)
  return handle
}

export const computeArtifactDigest = (input: string | Uint8Array): string =>
  createHash('sha256').update(input).digest('hex')

/** Test-only node listing (optionally by kind) read straight from the ledger's run-scoped SQLite rows. */
export function listLedgerCapabilities(
  ledger: CapabilityLedger,
  kind?: CapabilityKind,
): CapabilityNode[] {
  const sql = `SELECT * FROM capability_nodes WHERE run_id = ?${kind ? ' AND kind = ?' : ''} ORDER BY created_at_ms ASC, cap_id ASC`
  const rows = ledger.db
    .prepare(sql)
    .all(...(kind ? [ledger.runId, kind] : [ledger.runId])) as DbRow[]
  return rows.map(rowToNode)
}
