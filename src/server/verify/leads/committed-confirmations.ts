/**
 * What a run's committed Tier 1 findings proved, read back from their durable receipts. A kernel capsule is sealed per
 * evaluation (one round), so a confirmed capsule alone proves nothing: its operation may have failed round 2. The receipt
 * the `FindingSink` commits with the finding is the authority; a capsule only lends it the protocol opId it lacks.
 * Pure, synchronous, zero I/O.
 */
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import { provedOperationOf } from './explore-lead-admission.ts'
import type { ConfirmedProbe, LedgerOperation } from './lead-admission.ts'

/** The receipt of one committed finding. */
type CommittedReceipt = ReplayProofReceiptRow['receipt']

/**
 * The operations one committed receipt proved, as the live ledger observed them: its own target, keyed by the opId of
 * the confirmed probes it cites there. With no such probe (a finding that sealed no capsule) the target alone names it.
 */
export function committedOperationsOf(
  receipt: CommittedReceipt,
  probes: readonly ConfirmedProbe[],
): readonly LedgerOperation[] {
  const { origin, method, pathAndQuery } = receipt.target
  if (method === undefined || pathAndQuery === undefined) return []
  const provedAs = (opId: string): LedgerOperation =>
    provedOperationOf({ origin, method, pathAndQuery }, opId, receipt.vulnClass)
  const cited = probes.flatMap(p => {
    if (!receipt.exchangeIds.includes(p.exchangeId)) return []
    const o = provedAs(splitOperationSuffix(p.operationKey).opId)
    return p.origin === o.origin && p.operationKey === o.operationKey ? [o] : []
  })
  return cited.length === 0
    ? [provedAs('')]
    : [...new Map(cited.map(o => [o.operationKey, o])).values()]
}
