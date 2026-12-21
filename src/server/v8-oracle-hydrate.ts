/** Host-transcript hydration for v8 extended oracle families and logical-key matching for `state_transition_binding`. */
// Live re-export shim of the verbatim v8-oracle-hydrate.ts split (liveShimUntil c63-w1z).
export {
  hasAuthorityInTenant,
  isPrivilegedActorOrRole,
  mergePersonaRoleLabel,
  collectElevatedTenants,
  TENANT_SCOPE_KEY_RE,
  tenantRouteOwnerSegRe,
  resolveHostTargetTenant,
  collectHostKnownTenants,
  buildCapOriginIndex,
} from './kernel/support/hydrate-1.ts'
export type {
  HydratableOobEvent,
  HydratableBrowserTrace,
  HydratableTranscriptIndex,
  EconomicAutoHydrateContext,
  TenantAuthorityResult,
  CapEmitterOrigin,
  CapOriginIndex,
} from './kernel/support/hydrate-1.ts'
export {
  isHydratedStub,
  toOracleRecord,
  matchesHydratedRecord,
  findConflictingOracleInputKeys,
  normalizeV8OracleInputKeys,
} from './kernel/support/hydrate-2.ts'
export type { V8OracleInferenceResult } from './kernel/support/hydrate-2.ts'
export {
  inferV8OracleFamilyDetailed,
  extractLedgerBalanceMap,
  filterEconomicActionRecords,
} from './kernel/support/hydrate-3.ts'
export {
  selectAutoEconomicActions,
  resolveEconomicActionRecords,
  isControlDeniedAction,
  deriveBalanceConservationOperands,
  resolveOpaqueDualCacheBleedTarget,
  extractCanonicalEntityTokens,
} from './kernel/support/hydrate-4.ts'
export {
  collectServerMintedEntityIds,
  collectPossiblyMintedEntityIds,
  extractHostTargetMarkers,
  readableHostMarkers,
  hydrateV8OracleInput,
  selectStateTransitionPair,
  TERMINAL_CLASS_CONTRACT,
  resolveTerminalContract,
  entryMatchesEntity,
  entryMatchesCorrelation,
  entryCarriesRequestToken,
  cleanExactPath,
  matchesNormalizedDotSegmentPath,
  canonicalNonAuthQuery,
  sanitizeEmbeddedProofReceipt,
  collectUrlParamTokens,
} from './kernel/support/hydrate-5.ts'
export type { HostTargetMarkers, TerminalContractKind } from './kernel/support/hydrate-5.ts'
export {
  resolveV8OracleFamilyOrDiagnostic,
  partitionNonCausalControlHops,
} from './kernel/support/hydrate-6.ts'
export {
  inferSupplementalHostCausalEdges,
  diagnoseRejectedTerminalControls,
} from './kernel/support/hydrate-7.ts'
export {
  resolveEntryIdentity,
  findEntityCreationExchange,
  isPreCreationNonexistenceControl,
  normalizeTerminalVulnClass,
} from './v8-oracle-families.ts'
export type { HydratableEntry } from './kernel/ir/transcript-entry.ts'
