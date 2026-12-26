/** The `SwarmBoard` confirmation dedup key: two receipts are one confirmation only when every part of it is equal. */
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import type { OracleRef } from '../../verify/coding-prove/prove-oracle-routing.ts'
import type { SwarmConfirmationInput } from './shared-plane-receipts.ts'

/**
 * The classes `settles` names are part of the key: one multi-class oracle proves sibling classes (`cmdi` and `ssti` of
 * `compute_expr`) on one operation, each with its own receipt and its own leads.
 */
export function confirmationDedupKey(
  { oracle, origin }: Pick<SwarmConfirmationInput, 'oracle' | 'origin'>,
  operationKey: CanonicalOperationKey,
  settles: readonly OracleRef[],
): string {
  return JSON.stringify([oracle, origin, operationKey, settles])
}
