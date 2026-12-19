/** CompositeProofReceipt — v8 1..8-hop DAG verifier over host-signed transcripts. */
// Live re-export shim of the verbatim composite-receipt.ts split (liveShimUntil c63-w1z).
export {
  HOP_SURFACES,
  CAUSAL_EDGE_KINDS,
  REPLAY_MODES,
  capabilityHandleSchema,
  sha256HexSchema,
  hopReceiptSchema,
  valueBindingEdgeSchema,
  derivedCryptoBindingEdgeSchema,
  stateTransitionBindingEdgeSchema,
  asyncPivotBindingEdgeSchema,
  causalEdgeBindingSchema,
  terminalImpactSchema,
  compositeProofReceiptSchema,
} from './kernel/receipts/composite-receipt-1.ts'
export type {
  HopSurface,
  CausalEdgeKind,
  ReplayMode,
  HopReceipt,
  CausalEdgeBinding,
  TerminalImpact,
  CompositeProofReceipt,
  HostCryptoAttestation,
  HostTranscriptEntry,
  HostOobEvent,
  HostBrowserTrace,
  HostAsyncPollRecord,
  HostSignedTranscript,
  HostSignableRecord,
  CompositeOracleEvaluator,
  CompositeVerifyOptions,
  VerifiedEdgeResult,
  CompositeFailureStage,
  CompositeReceiptVerification,
} from './kernel/receipts/composite-receipt-1.ts'
export {
  deriveSignedTerminalOrigin,
  verifyHopTargetsAgainstExchanges,
} from './kernel/receipts/composite-receipt-2.ts'
export {} from './kernel/receipts/composite-receipt-3.ts'
export {} from './kernel/receipts/composite-receipt-4.ts'
export {
  registerDefaultCompositeOracleEvaluator,
  UnregisteredOracleEvaluatorError,
} from './kernel/receipts/composite-receipt-5.ts'
export {} from './kernel/receipts/composite-receipt-6.ts'
export {
  verifyCompositeReceipt,
  singleReceiptToComposite,
} from './kernel/receipts/composite-receipt-7.ts'
export { TERMINAL_CLASS_CONTRACT } from './v8-oracle-hydrate.ts'
export type { TerminalContractKind } from './v8-oracle-hydrate.ts'
export { sha256Hex, signHostRecord, verifyHostRecordSignature } from './kernel/invariants/index.ts'
export {
  UNIVERSAL_EVIDENCE_PRIMITIVES,
  resolveUniversalPrimitive,
  type UniversalEvidencePrimitive,
} from './v8-oracle-families.ts'
