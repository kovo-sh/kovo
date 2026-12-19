/**
 * V10-P2 cross-tenant canary-taint oracle (pure, fail-closed): the C95-S4 strangler `liveShimUntil` re-export shim.
 * The oracle lives in five acyclic modules (`scripts/path-moves.d/tenancy-canary-strangler.json`):
 * `tenancy-canary-primitives.ts` (shared leaf) -> `-admission.ts` (Stage 1) -> `-probe.ts` (Stage 2) ->
 * `-settlement.ts` (Stage 3) -> `-orchestrator.ts` (entry). Callers keep importing this path until `c95-s4`.
 */
export { evaluateTenancyCanary } from './tenancy-canary-orchestrator.ts'
export {
  isCanonicalUnfilteredCollectionRead,
  isCanonicalUnfilteredReadSingle,
  type TenancyCanaryVerdict,
} from './tenancy-canary-primitives.ts'
/** C111-W1: helpers moved to `kernel/support/`; re-exported until the c111 cutover deletes this oracle. */
export type {
  HostCanaryMintRecord,
  HostTenancySettlementInput,
  LiveTenancySettlementInput,
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
