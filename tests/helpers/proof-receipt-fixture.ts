/**
 * Test fixture builder for floor `ProofReceipt`s: parses a fixture shape through the kernel's own
 * `proofReceiptSchema` (moved out of the kernel by B2D W2.1 once its last production caller was retired). Every
 * receipt built here is still re-checked by the live kernel (`verifyReceipt`).
 */
import type { z } from 'zod'
import { proofReceiptSchema, type ProofReceipt } from '../../src/server/proof-receipt.ts'

export function buildProofReceipt(input: z.input<typeof proofReceiptSchema>): ProofReceipt {
  return proofReceiptSchema.parse(input)
}
