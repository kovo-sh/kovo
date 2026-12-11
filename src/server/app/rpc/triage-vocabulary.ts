/**
 * Triage vocabularies for the `src/actions-triage.ts` validators. Validators ship in the client bundle,
 * so this module holds only literal tuples; server vocabularies are imported type-only (erased) and each
 * tuple `satisfies` its server union, so a member the server does not accept fails `tsc`.
 */
import type {
  OperatorSeverityOverride,
  OperatorTriageStatus,
} from '../../core/dedup/finding-codec.ts'
import type { PatchProposalReviewStatus } from '../../storage/repos/findings-remediation.ts'

export type {
  OperatorSeverityOverride,
  OperatorTriage,
  OperatorTriageStatus,
  TriagedFinding,
} from '../../core/dedup/finding-codec.ts'
export type { PatchProposalReviewStatus } from '../../storage/repos/findings-remediation.ts'

export const operatorTriageStatuses = [
  'open',
  'confirmed_by_operator',
  'accepted_risk',
  'false_positive',
  'fixed',
] as const satisfies readonly OperatorTriageStatus[]
export const operatorSeverityOverrides = [
  'critical',
  'high',
  'medium',
  'low',
  'informational',
  'info',
] as const satisfies readonly OperatorSeverityOverride[]
export const patchProposalReviewStatuses = [
  'approved',
  'rejected',
  'pending',
] as const satisfies readonly PatchProposalReviewStatus[]
