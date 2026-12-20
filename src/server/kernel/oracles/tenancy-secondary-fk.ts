/**
 * V10-W7 cross-tenant secondary-FK write oracle + shared pure tenancy helpers: the C95-S4 strangler `liveShimUntil`
 * re-export shim. The oracle lives in five acyclic modules (`scripts/path-moves.d/tenancy-secondary-fk-strangler.json`):
 * `tenancy-secondary-fk-primitives.ts` (shared leaf) -> `-admission.ts` (Stage 1) -> `-readback.ts` (Stage 2) ->
 * `-settlement.ts` (Stage 3) -> `-orchestrator.ts` (entry). Callers keep importing this path until `c95-s4`.
 */
export { evaluateSecondaryFkWrite } from './tenancy-secondary-fk-orchestrator.ts'
export type { CanonicalReadChecks } from './tenancy-secondary-fk-admission.ts'
export {
  addressesObjectForCredit,
  dataPayloadContainsCanary,
  emptyEvidence,
  hasEmptyQuery,
  hasRangeHdr,
  ownerAnchorCarriesCanary,
  rawResponseContainsCanary,
  responseCanaryPresence,
  sealedBefore,
  seqOrder,
  seqOrderValid,
  targetsExactObject,
  withOrderUnsat,
  type TenancyOrderObligation,
  type TenancyOrderUnsat,
} from './tenancy-secondary-fk-primitives.ts'
export {
  anonStateRefusal,
  anyPublicVeto,
  creditsBetweenSeq,
  dataPayloadMayContainCanary,
  hasEmptyReqBody,
  hasPublicVeto,
  isBetweenSeq,
  NEVER_INERT,
  type AnonRefused,
} from './tenancy-secondary-fk-settlement.ts'
/** C69-W1-K1-FLOORS-AND-VSI: the entity-id floors live in the k2 leaf; re-exported for zero caller churn. */
export {
  hasPeriodicBody,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
} from '../support/value-provenance.ts'
/** OB-W2A prep3: the pure response-leaf primitives live in the k2 leaf; re-exported for zero caller churn. */
export {
  stripErrorSubtrees,
  touchRefutesTargetCredit,
} from '../support/tenancy-response-leaf-primitives.ts'
