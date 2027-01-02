/** Whether a finding settles a STORED lead, read from the sealed rounds the lead names (`layer: verify`). */
import { storedWitnessSnapshotIds } from '../../../lead.ts'
import { sealedAttemptsOf } from '../../storage/repos/proof-evidence-reads.ts'
import type { LeadToSettle } from '../../storage/repos/verification-leads.ts'
import type { Store } from '../../store.ts'
import { settlesReviewOf } from '../policy-corroboration/verdict-facts-shared.ts'
import { readKernelInputSnapshot } from '../replay/kernel-input-snapshot.ts'
import { settlesClaim } from './confirmed-operation.ts'
import { isScriptLeadName, leadClaimOf, type LeadClaim } from './lead-claim.ts'

type SealedRounds = Pick<Store, 'client' | 'createKisExchangeReader'>

/** The sealed rounds the lead names; `null`: its evidence cannot be read. */
function roundIdsOf({ kisSnapshotId, evidence }: LeadToSettle): readonly string[] | null {
  const witnesses = evidence === 'malformed' ? null : storedWitnessSnapshotIds(evidence)
  return (
    witnesses && [...new Set([...(kisSnapshotId === null ? [] : [kisSnapshotId]), ...witnesses])]
  )
}

/** What each round of the lead claims; `null`: it names none, or one that is not on record or cannot be read. */
function claimsOfLead(
  store: SealedRounds,
  runId: string,
  lead: LeadToSettle,
): readonly LeadClaim[] | null {
  const ids = roundIdsOf(lead)
  if (ids === null || ids.length === 0) return null
  const rounds = sealedAttemptsOf(store.client, runId, ids)
  if (rounds.length !== ids.length) return null
  const reader = store.createKisExchangeReader(runId)
  try {
    const read = rounds.map(json => readKernelInputSnapshot(json, reader.read))
    const claims = read.flatMap(r => (r.ok ? [leadClaimOf(r.snapshot)] : []))
    return claims.length === rounds.length ? claims : null
  } finally {
    reader.dispose()
  }
}

/**
 * Whether a finding of `vulnClass` on the operation of `lead` leaves nothing to argue for it. The stored name of a script
 * lead does not say how its scripts came in, so such a lead is settled only when the finding covers every round it names.
 */
export function settlesStoredLead(
  store: SealedRounds,
  runId: string,
  vulnClass: string,
  lead: LeadToSettle,
): boolean {
  if (!settlesReviewOf(vulnClass, lead.vulnClass)) return false
  if (!isScriptLeadName(lead.vulnClass)) return true
  return claimsOfLead(store, runId, lead)?.every(claim => settlesClaim(vulnClass, claim)) ?? false
}
