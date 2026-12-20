/**
 * V10-P2 intra-tenant RBAC/BFLA oracle (pure, sync, fail-closed): the strangler `liveShimUntil` re-export shim. The
 * oracle lives in six acyclic modules (`scripts/path-moves.d/intra-tenant-rbac-strangler.json`):
 * `intra-tenant-rbac-primitives.ts` (shared leaf) -> `-premise.ts` (Stage 1) -> `-controls.ts` (Stage 2) ->
 * `-write-marker.ts` (Stage 3a) -> `-settlement.ts` (Stage 3) -> `-orchestrator.ts` (entry). Callers keep importing
 * this path until `c95-s4`.
 */
export { evaluateIntraTenantRbac } from './intra-tenant-rbac-orchestrator.ts'
export {
  markerSwapControl,
  type CapabilityGuardBinding,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRbacVerdict,
  type IntraTenantRolePremise,
  type RoleDefiningEffectKind,
} from './intra-tenant-rbac-primitives.ts'
export type { DynamicRolePremise } from '../causal/rbac-dynamic-premise-eval.ts'
export type { VisibilityItemCollectionPremise } from '../support/rbac-wire-visibility-denial.ts'
export type {
  DynamicEffectRank,
  DynamicSiblingDenialPremise,
  ServerPageGatePremise,
} from '../support/rbac-wire-premise-kit.ts'
