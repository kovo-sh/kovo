/** Tier-1 evidence primitives (A2): pure, fail-closed, 0-LLM, over host-signed records. */
// Live re-export shim of the verbatim v8-oracle-families.ts split (liveShimUntil c63-w1z).
export {
  isOk,
  findNonErrorBatchRecord,
  extractTenantMarkers,
  canonicalSignedResource,
  extractIssuedSignedUrl,
  deriveRecordAuthzDimension,
  extractResponseScope,
} from './kernel/oracles/family-1.ts'
export type {
  V8OracleFamily,
  V8SurfaceKind,
  CausalBindingKind,
  SignatureVerifier,
  HostSignedRecord,
  HostAuthzDimension,
} from './kernel/oracles/family-1.ts'
export {
  serverBoundGrantTenant,
  intermediateLifecycleState,
  isJobOrHandleStub,
  hasSubstantivePayload,
  UNIVERSAL_EVIDENCE_PRIMITIVES,
  resolveUniversalPrimitive,
  isMaskedReadPayload,
  distinctSurfaceCount,
  authDeniedStatus,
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
  readbackStateFingerprint,
  compareChronoAsc,
} from './kernel/oracles/family-3.ts'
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
  EconomicConservationInput,
} from './kernel/oracles/family-5.ts'
export {
  evaluateEconomicConservation,
  evaluateCryptographicScopeReplay,
  evaluateParserCacheDifferential,
  evaluateV8OracleFamily,
} from './kernel/oracles/family-6.ts'
export type {
  CryptographicScopeReplayInput,
  ParserDifferentialInput,
  CachePrimedDifferentialInput,
  ParserCacheDifferentialInput,
  CrossSurfaceHopRole,
  CrossSurfaceHop,
  CrossSurfacePivotInput,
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
