import { publicResponseCheckIds } from '../domain.ts'
import type { AssessmentCheckId, Candidate } from '../domain.ts'

export function availableReviewChecks(assets: Candidate[]): readonly AssessmentCheckId[] {
  return assets.some(asset => asset.accessPolicy)
    ? [...publicResponseCheckIds, 'access-policy']
    : publicResponseCheckIds
}
