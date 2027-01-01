/** Tier-1 evidence primitives (A2): pure, fail-closed, 0-LLM, over host-signed records. */
// Live re-export shim of the verbatim v8-oracle-families.ts split (liveShimUntil c63-w1z).
export {
  isOk,
  findNonErrorBatchRecord,
  extractTenantMarkers,
  holdsOwnTenantOnlyVeto,
  scanTenantMarkers,
  canonicalSignedResource,
  extractIssuedSignedUrl,
  deriveRecordAuthzDimension,
  extractResponseScope,
  BATCH_DENIAL_KEYS,
  isPlainKey,
  TENANT_MARKER_KEYS,
} from './kernel/oracles/family-1.ts'
export type {
  V8OracleFamily,
  V8SurfaceKind,
  CausalBindingKind,
  SignatureVerifier,
  HostSignedRecord,
  HostAuthzDimension,
  TenantMarkerScan,
} from './kernel/oracles/family-1.ts'
export {
  intermediateLifecycleState,
  isJobOrHandleStub,
  hasSubstantivePayload,
  UNIVERSAL_EVIDENCE_PRIMITIVES,
  isMaskedReadPayload,
  distinctSurfaceCount,
  evaluateJsonPathNumber,
  evaluateQuantityInvariant,
} from './kernel/oracles/family-2.ts'
export type {
  V8OracleDecision,
  UniversalEvidencePrimitive,
  UniversalPrimitiveDecision,
  StateDeltaConservationInput,
  WireDifferentialProperty,
  WireFramingCacheDifferentialInput,
} from './kernel/oracles/family-2.ts'
export {
  concreteTarget,
  evaluateStateDeltaAndConservation,
  evaluateWireFramingAndCacheDifferential,
  normalizeTerminalVulnClass,
  matchesExactTenantIdentifier,
  containsExactTenantToken,
  normalizeGuardPath,
  DYNAMIC_SEG_RE,
  resolveEntryIdentity,
  hostKnownTenants,
  deniedControlBindsAction,
  hasDeniedControlFor,
  compareChronoAsc,
} from './kernel/oracles/family-3.ts'
export { readbackStateFingerprint } from './kernel/support/json-leaves.ts'
export type { OwnScopeGuardParams } from './kernel/oracles/family-3.ts'
export {
  checkPrincipalScope,
  evaluateOwnScopeTerminalGuard,
  entryRefsEntity,
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
  resolveEntityLessReadStateTransition,
  findPreMutationDeniedControl,
  DUAL_TENANT_ABAC_MODES,
  DUAL_TENANT_CACHE_BLEED_MODE,
  resolveTenantRole,
  hasTenantRoleAtLeast,
} from './kernel/oracles/family-4.ts'
export type {
  AccessPrincipalScope,
  AccessDifferentialInput,
  AblationSelectionHelpers,
  DualTenantActor,
  DualTenantCrossOrgTransferInput,
  DualTenantCacheBleedInput,
  DualTenantBatchPartialAuthzInput,
  DualTenantAbacInput,
} from './kernel/oracles/family-4.ts'
export {
  evaluateAccessDifferential,
  evaluateDualTenantAbac,
  evaluateTemporalRevocation,
} from './kernel/oracles/family-5.ts'
export type {
  TemporalRevocationInput,
  OverRefundInput,
  BalanceMintingInput,
  UnderpaidFulfillmentInput,
  IneligibleDiscountInput,
  QuantityConservationInput,
  LegacyEquationConservationInput,
} from './kernel/oracles/family-5.ts'
export {
  evaluateLegacyEquationConservation,
  evaluateCryptographicScopeReplay,
  evaluateParserCacheDifferential,
  evaluateV8OracleFamily,
} from './kernel/oracles/family-6.ts'
export type {
  CryptographicScopeReplayInput,
  ParserDifferentialInput,
  CachePrimedDifferentialInput,
  ParserCacheDifferentialInput,
  V8OracleInputMap,
  V8ImpactCarrier,
} from './kernel/oracles/family-6.ts'
export {
  classifyTerminalEffect,
  isCapabilityMintReadback,
  isCapabilityOrGrantMintResponse,
  type EffectClassification,
  type EffectClassificationInput,
  type MintRecordLike,
  type TerminalEffectKind,
} from './kernel/oracles/effect-typing.ts'
export { resolveCompositeTerminalContract } from './oracle-spec.ts'
export {
  evaluateOriginParity,
  normalizeExchangeOrigin,
  originsAgree,
  type OriginBearing,
  type OriginParityRejection,
  type OriginParityResult,
} from './kernel/support/v8-family-evidence.ts'
