/**
 * The one typed `receipt_unbuildable` schema reject, shared by the terminal oracle registry's single-hop path and
 * `verifyReceipt` (`proof-receipt-8.ts`): a receipt that fails the `ProofReceipt` schema cannot build a
 * verdict, so prove / retry consumers classify it by code, never by the English `reason`.
 */
import type { ZodError } from 'zod'
import type { ReceiptVerification } from '../../core/receipts/receipt-records.ts'

/** The schema reject: the first zod issue's path + message as the bounded reason (400-char bound). */
export function receiptSchemaUnbuildable(error: ZodError): ReceiptVerification {
  const issue = error.issues[0]
  const where = issue?.path.join('.') || 'receipt'
  return {
    confirmed: false,
    vulnClass: 'invalid',
    rule: 'none',
    failureCode: 'receipt_unbuildable',
    reason: `Receipt failed schema validation: ${where} ${issue?.message ?? ''}`.slice(0, 400),
    observed: 'invalid receipt',
    expected: 'a well-formed ProofReceipt',
  }
}
