/** A board that hands over one seam-published host proof whose confirming rounds mutated `mutation`. */
import type { MutationIdentity } from '../../src/server/core/dedup/finding-fingerprint.ts'
import type { HostConfirmedProof } from '../../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { buildPersistedProveArtifact } from '../../src/server/verify/coding-prove/prove-artifact.ts'

export function hostProofOf(
  receiptId: string,
  mutation: MutationIdentity,
): { readonly takeHostProof: () => HostConfirmedProof } {
  const artifact = buildPersistedProveArtifact({
    proof: { oracle: 'query_differential', script: 'return 1', targetPath: '/' },
    ...{ targetOrigin: 'http://app-a.test', personas: [], createdAt: 1 },
  })
  const calibration = { severity: 'high', cvssScore: 8.1, primitive: 'fixture' } as const
  return { takeHostProof: () => ({ receiptId, artifact, calibration, mutation }) }
}
