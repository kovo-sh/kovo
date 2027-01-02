/**
 * Which operation a committed finding proved, and what it leaves to argue there: one identity for the live ledger, a
 * resumed run's read-back and the lead selector. Pure, synchronous, zero I/O (it takes only types from the selector: no
 * runtime cycle).
 */
import {
  canonicalLeadOperationKey,
  confirmedOperationKeyCovers,
} from '../../core/url/lead-operation-key.ts'
import { settlesReviewOf } from '../policy-corroboration/verdict-facts-shared.ts'
import type { LeadOperation, LedgerOperation } from './lead-admission.ts'

/** Lead origin identity (trailing slashes dropped, lower-cased). */
export const leadOrigin = (origin: string): string =>
  origin.trim().replace(/\/+$/, '').toLowerCase()

/** The request target of a committed receipt: `method` is the recorded wire verb (`WS` for a conversation). */
interface ProvedTarget {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
}

/** THE ledger entry of a receipt target, for the live ledger and for a resumed run's read-back alike. */
export const provedOperationOf = (
  { origin, method, pathAndQuery }: ProvedTarget,
  opId: string | undefined,
  vulnClass: string,
): LedgerOperation => ({
  origin: leadOrigin(origin),
  operationKey: canonicalLeadOperationKey(method, pathAndQuery, opId),
  vulnClass,
})

/** The finding leaves nothing to argue for `oracle` on the operation: same operation, and its class settles the question. */
export const confirmationCovers = (
  c: LedgerOperation,
  operation: LeadOperation,
  oracle: string,
): boolean =>
  c.origin === operation.origin &&
  confirmedOperationKeyCovers(c.operationKey, operation.operationKey) &&
  settlesReviewOf(c.vulnClass, oracle)
