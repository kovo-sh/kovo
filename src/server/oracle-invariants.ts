/**
 * Pure semantic impact validators shared by `replay-verifier.ts` and `verify-rpc.ts` (same evidence, same verdict).
 * A differential shows arms differ, not that the difference is impact: vertical BFLA needs a role/tenant differential;
 * roles rank owner > admin > member > viewer per tenant; a denied control is boundary evidence; mass assignment needs a
 * persisted protected request field read back by a clean control; CSRF needs an ambient non-Strict cookie, persisted
 * change and `csrf_state_change`; read disclosure needs a non-public attribute the probe actor does not own.
 * Defensive QA: these falsify over-claims and never invent impact.
 */
// Live re-export shim of the verbatim oracle-invariants.ts split (liveShimUntil c63-w1z).
export {
  ROLE_RANK,
  normalizeRole,
  roleRank,
  parseRoleMemberships,
  parseRoleTenants,
  parseRoleLabel,
  resolvePersonaIdentity,
  actorTenants,
  actorsShareTenant,
  actorsAreCrossTenant,
  isMutatingMethod,
  isReadMethod,
  isReadOnlyGraphqlRequest,
  stepMutatesState,
  stepReadsState,
  isDeniedControlStatus,
  isUnknownDerivedPrincipal,
  deniedControlTenantCompatible,
  assessPublicness,
  ACTIVE_MARKUP_RE,
  classifyImpactDescriptor,
  matchRegisteredCanary,
  isProtectedField,
  isPriceField,
  stateDelta,
} from './kernel/invariants/oracle-invariants-1.ts'
export type {
  ImpactClass,
  BoundaryClass,
  RoleMembership,
  PersonaIdentityInput,
  ResolvedPersonaIdentity,
  PersonaIdentityFallbackCounter,
  ResolvePersonaIdentityOptions,
  BusinessInvariantBound,
  StateDelta,
  StateDeltaOptions,
} from './kernel/invariants/oracle-invariants-1.ts'
export {
  collectCatalogPrices,
  isEligibleSecretFingerprint,
  findVictimDisclosedFingerprints,
  isObjectScopedRequest,
  hasForeignTenantOrOwnerDisclosure,
} from './kernel/invariants/oracle-invariants-2.ts'
export type {
  AuthorizationAssessment,
  ReadDisclosureResult,
  MassAssignmentAssessment,
  BusinessLogicAssessment,
  CitedWindowCompletenessResult,
  RepeatedTransitionNumericDelta,
  RepeatedTransitionArrayDelta,
  RepeatedTransitionCandidate,
} from './kernel/invariants/oracle-invariants-2.ts'
export {
  checkCitedWindowCompleteness,
  verifyRepeatedTransitionControl,
} from './kernel/invariants/oracle-invariants-3.ts'
export type {
  InjectionEvidence,
  RepeatedTransitionControlResult,
  InjectionFamily,
} from './kernel/invariants/oracle-invariants-3.ts'
export {
  assessMassAssignmentImpact,
  injectionFamilyFromTyped,
  hasNonceInExecutableMarkupContext,
} from './kernel/invariants/oracle-invariants-4.ts'
export type {
  ImpactInput,
  InjectionFamilyScope,
  StatusOnlyDivergence,
  MarkupAssessment,
  CsrfAssessment,
} from './kernel/invariants/oracle-invariants-4.ts'
export {
  assessReadDisclosure,
  assessCsrfImpact,
  IMPACT_CLASS_CWES,
  evidenceClassLabel,
  alignClaimClass,
  knownOracleEvent,
  routeFamily,
} from './kernel/invariants/oracle-invariants-5.ts'
export type { EvidenceClassLabel } from './kernel/invariants/oracle-invariants-5.ts'
export { assessBusinessLogicImpact } from './kernel/invariants/oracle-invariants-6.ts'
export {
  assessStatusOnlyDivergence,
  assessInjectionImpact,
  assessMarkupImpact,
  PUBLIC_ROUTE_RE,
} from './kernel/invariants/oracle-invariants-7.ts'
export {
  assessAuthorizationImpact,
  assessImpactEvidence,
} from './kernel/invariants/oracle-invariants-8.ts'
export type {
  BoundaryArm,
  BoundaryAssessment,
  BoundaryInput,
} from './kernel/invariants/oracle-invariants-8.ts'
export { assessMfaBypass, assessBoundary } from './kernel/invariants/oracle-invariants-9.ts'
export type { MfaAssessment } from './kernel/invariants/oracle-invariants-9.ts'
export { flattenJson } from './proof-kernel/reflection.ts'
export type {
  ActorIdentity,
  AmbientAuth,
  ImpactAssessment,
  ImpactStep,
  RegisteredCanaryMarker,
  RoleName,
  StructuredSecretFingerprint,
} from './kernel/ir/oracle-invariants-types.ts'
