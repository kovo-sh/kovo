/**
 * Shared pure tenancy helpers: the C95-S4 strangler `liveShimUntil` re-export shim over
 * `tenancy-secondary-fk-primitives.ts` (shared leaf) and `tenancy-secondary-fk-settlement.ts` (publicness vetoes)
 * (`scripts/path-moves.d/tenancy-secondary-fk-strangler.json`). Callers keep importing this path until `c95-s4`.
 */
export {
  dataPayloadContainsCanary,
  emptyEvidence,
  hasEmptyQuery,
  hasRangeHdr,
  ownerAnchorCarriesCanary,
  rawResponseContainsCanary,
  responseCanaryPresence,
  sealedBefore,
  seqOrder,
  targetsExactObject,
  withOrderUnsat,
  type TenancyOrderObligation,
  type TenancyOrderUnsat,
} from '../support/tenancy-secondary-fk-primitives.ts'
export {
  anyPublicVeto,
  dataPayloadMayContainCanary,
  hasEmptyReqBody,
  hasPublicVeto,
  NEVER_INERT,
  type AnonRefused,
} from '../support/tenancy-secondary-fk-settlement.ts'
/** C69-W1-K1-FLOORS-AND-VSI: the entity-id floors live in the k2 leaf; re-exported for zero caller churn. */
export {
  hasPeriodicBody,
  isHighEntropyTenancyCanary,
  isValidBaselineObjectId,
} from '../support/value-provenance.ts'
/** OB-W2A prep3: the pure response-leaf primitives live in the k2 leaf; re-exported for zero caller churn. */
export { stripErrorSubtrees } from '../support/tenancy-response-leaf-primitives.ts'
