/** Reads back the one sealed attempt of a lead that a Tier 2 review judged. */
import { storedWitnessSnapshotIds } from '../../lead.ts'
import { sealedAttemptsOf } from '../storage/repos/proof-evidence-reads.ts'
import type { StoredVerificationLead } from '../storage/repos/verification-leads.ts'
import type { StorePart } from '../store.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../verify/replay/kernel-input-snapshot.ts'
import { claimViewOf } from '../verify/replay/kis-sealed-claims-codec.ts'

/** The attempt of `lead` whose probe is `probeExchangeId`; `null`: it is not on record or cannot be read. */
export function judgedAttemptOf(
  store: StorePart<'client' | 'createKisExchangeReader'>,
  runId: string,
  lead: Pick<StoredVerificationLead, 'kisSnapshotId' | 'evidence' | 'oracle'>,
  probeExchangeId: string,
): KernelInputSnapshotV1 | null {
  const named = [lead.kisSnapshotId ?? [], storedWitnessSnapshotIds(lead.evidence) ?? []].flat()
  const sealed = sealedAttemptsOf(store.client, runId, [...new Set(named)])
  if (sealed.length === 0) return null
  const reader = store.createKisExchangeReader(runId)
  try {
    for (const json of sealed) {
      const read = readKernelInputSnapshot(json, reader.read)
      if (read.ok && read.snapshot.claims.probe === probeExchangeId)
        return claimViewOf(read.snapshot, lead.oracle)
    }
    return null
  } finally {
    reader.dispose()
  }
}
