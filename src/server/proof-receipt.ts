/**
 * ProofReceipt — the single confirmation primitive.
 *
 * A finding is `runtime_confirmed` only when a receipt names the class, exact
 * target, host-recorded exchanges / signed OOB events carrying the proof, and the
 * claimed delta. `verifyReceipt()` re-derives it from the transcript via the shared
 * `oracle-invariants` model (~1 ms); it never trusts a model summary, a
 * declarative spec, or a lone receipt field.
 *
 * The receipt is transport-agnostic: floor replays (HTTP), async
 * `pending_oob` callbacks and browser traces
 * all produce it, so promotion, retest and reporting share one
 * confirmation path.
 */
// Live re-export shim of the verbatim proof-receipt.ts split (liveShimUntil c63-w1z).
export { receiptIdSchema, proofReceiptSchema } from './kernel/receipts/proof-receipt-1.ts'
export { HostMintedOracle, defaultHostMintedOracle } from './kernel/support/host-mint-oracle.ts'
export type {
  ProofReceipt,
  ExpressionConstructFamily,
  HostMintedExpressionChallenge,
  TimingConstructFamily,
  HostMintedTimingChallenge,
  HostMintedRedirectCanary,
  BooleanPairStyle,
  BooleanPairArm,
  HostMintedBooleanPairChallenge,
  HostStampedBooleanPair,
} from './kernel/receipts/proof-receipt-1.ts'
export {
  signOobCallback,
  verifyOobCallbackSignature,
  receiptRuleFor,
  isConservationConflictStatus,
} from './kernel/receipts/proof-receipt-2.ts'
export type {
  ReceiptTranscriptEntry,
  ReceiptOobEvent,
  ReceiptBrowserTrace,
  ReceiptTranscript,
  VerifyReceiptOptions,
  ReceiptVerification,
} from './kernel/receipts/proof-receipt-2.ts'
export {
  entryHasVaultScrubbedRequestPlane,
  exactPathnameOf,
  extractRequestParamMap,
  derivedTimingVulnClassForFamily,
  verifyHostExpressionProbe,
} from './kernel/receipts/proof-receipt-3.ts'
export type {
  TimingArmIdentity,
  EvaluatedExpressionProbeCheck,
} from './kernel/receipts/proof-receipt-3.ts'
export {
  isCrossSiteSendableCsrfRequest,
  diffRequestParams,
} from './kernel/receipts/proof-receipt-4.ts'
export { timingArmIdentityOf } from './kernel/receipts/proof-receipt-5.ts'
export { verifySignedUrlMintPair } from './kernel/receipts/proof-receipt-6.ts'
export type { ScriptProofExchange } from './kernel/receipts/proof-receipt-6.ts'
export { isUnverifiedTargetProbeStub } from './kernel/receipts/proof-receipt-7.ts'
export { verifyReceipt } from './kernel/receipts/proof-receipt-8.ts'
export { verifyHostEvidence } from './kernel/receipts/proof-receipt-9.ts'
export {
  proofReceiptMode,
  validateReplayAgentScriptEnvelope,
} from './kernel/support/replay-envelope-guard.ts'
export type { ProofReceiptMode } from './kernel/support/replay-envelope-guard.ts'
export { normalizeRequestCarrier } from './proof-kernel/reflection.ts'
export type { NormalizedRequestCarrier, RequestCarrierInput } from './proof-kernel/reflection.ts'
export { kernelOriginSchema } from './kernel/support/conversion-guards.ts'
export type { SqlBooleanBreakout } from './proof-kernel/boolean-differential.ts'
export type { ImpactClass, ImpactStep, RoleName } from './oracle-invariants.ts'
