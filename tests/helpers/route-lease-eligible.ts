/** The one eligibility rule (`evaluateLeaseEligibility`) asked with a request's own classification, as for a fixed route. */
import { evaluateLeaseEligibility } from '../../src/server/approval-pattern.ts'
import type { RequestMutationClassification } from '../../src/server/boundary/transport/request-admission.ts'

export const isRouteLeaseEligible = (classification: RequestMutationClassification): boolean => {
  const { kind: mutationKind, effectiveMethod, hasMultipart, isStructuralMutation } = classification
  const { hasCompressedBody, hasMethodOverride, hasOverCapBody, hasOverrideRisk } = classification
  return evaluateLeaseEligibility({
    ...{ scope: 'route', method: effectiveMethod, effectiveMethod, pathAndQuery: '/_lease/check' },
    ...{ mutationKind, hasMultipart, isStructuralMutation, isRaceBurst: false },
    ...{ hasCompressedBody, hasMethodOverride, hasOverCapBody, hasOverrideRisk },
    overrideScanIncomplete: classification.overrideScanIncomplete,
  }).eligible
}
