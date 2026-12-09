/** Test fixtures for capability-ledger rows: canonical `cap:hop_<id>:<slot>` handles + sha256 artifact digests. */
import { createHash } from 'node:crypto'
import { DERIVED_CAPABILITY_HANDLE_RE } from '../../src/server/capability-ledger.ts'

export function formatDerivedCapabilityHandle(hopId: string, slot: string): string {
  const handle = `cap:hop_${hopId.trim()}:${slot.trim()}`
  if (!DERIVED_CAPABILITY_HANDLE_RE.test(handle))
    throw new Error(`Invalid DerivedCapabilityHandle (hopId='${hopId}', slot='${slot}').`)
  return handle
}

export const computeArtifactDigest = (input: string | Uint8Array): string =>
  createHash('sha256').update(input).digest('hex')
