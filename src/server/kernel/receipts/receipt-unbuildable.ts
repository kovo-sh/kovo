/**
 * Typed `receipt_unbuildable` single-hop reject of the terminal oracle registry: a pointer receipt that fails the
 * `ProofReceipt` schema cannot build a verdict, so it carries the same host failure code `verifyReceipt` stamps
 * (`proof-receipt-8.ts`) and prove / retry consumers classify it by code, never by the English `reason`.
 */
import type { ZodError } from 'zod'
import type { ReceiptVerification } from './proof-receipt-2.ts'

/** The schema reject: the first zod issue's path + message as the bounded reason (same 400-char bound as the kernel). */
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
