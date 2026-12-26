/** Re-exports of the receipt schemas, host-minted challenge types and mint oracle for callers not yet moved. */
import type { BooleanPairArm, BooleanPairStyle } from '../ir/proof-receipt-types.ts'

export type {
  ExpressionConstructFamily,
  HostMintedExpressionChallenge,
  TimingConstructFamily,
  HostMintedTimingChallenge,
  HostMintedRedirectCanary,
} from '../../core/receipts/receipt-records.ts'
export {
  receiptIdSchema,
  proofReceiptSchema,
  type ProofReceipt,
} from '../../core/receipts/receipt-schemas.ts'
export type {
  HostMintedBooleanPairChallenge,
  HostStampedBooleanPair,
} from '../support/boolean-parity-core.ts'
export { HostMintedOracle, defaultHostMintedOracle } from '../support/host-mint-oracle.ts'
export type { BooleanPairArm, BooleanPairStyle }
