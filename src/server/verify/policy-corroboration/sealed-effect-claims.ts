/**
 * One sealed effect and every claim made on it. A proof seals one probe exchange under several oracles (`access_control`
 * and `field_scope_rls`), each its own lead; the effect is one, so it buys one review and at most one conviction, which
 * carries all those claims as a set. Pure.
 */
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { withoutObjectSelector } from '../../core/url/lead-operation-key.ts'
import type { StoredVerificationLead } from '../../storage/repos/verification-leads.ts'

/** What one lead claims of the effect. */
export type EffectClaim = Pick<StoredVerificationLead, 'vulnClass' | 'oracle'>

/** The distinct claims of `leads`, in one order whichever lead came first. */
export function claimsOfLeads(leads: readonly EffectClaim[]): readonly EffectClaim[] {
  const distinct = new Map(
    leads.map(({ vulnClass, oracle }) => [
      JSON.stringify([vulnClass, oracle]),
      { vulnClass, oracle },
    ]),
  )
  return [...distinct].toSorted(([a], [b]) => (a < b ? -1 : 1)).map(([, claim]) => claim)
}

/**
 * The operation whose leads may share an effect. An object selector is left out: two capsules of one exchange may attest
 * its object differently.
 */
export const effectOperationOf = ({
  origin,
  operationKey,
}: Pick<StoredVerificationLead, 'origin' | 'operationKey'>): string =>
  JSON.stringify([normalizeOrigin(origin), withoutObjectSelector(operationKey)])

/** The one effect a lead is argued on, whatever class or oracle it is stored under. A batched exchange holds several. */
export const sealedEffectKeyOf = (lead: StoredVerificationLead, probeExchangeId: string): string =>
  JSON.stringify([effectOperationOf(lead), probeExchangeId])
