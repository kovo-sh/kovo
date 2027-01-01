import type { ApprovalPolicy } from '../../../domain.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { EnvironmentMode } from '../../core/scope/policy.ts'
import type {
  ApprovalDecidedBy,
  ApprovalDecisionKind,
  ApprovalFailSafeReason,
  ApprovalRiskLevel,
} from '../../core/ports/storage-upward.ts'
import type { MultipartRequestKind } from './approval-judge-request-shape.ts'
import type { RequestMutationKind } from './request-admission-types.ts'

export type {
  ApprovalDecidedBy,
  ApprovalDecisionKind,
  ApprovalFailSafeReason,
  ApprovalRiskLevel,
} from '../../core/ports/storage-upward.ts'
export type ApprovalPolicyMode = ApprovalPolicy

export type ApprovalLeaseAuthorizer = (
  origin: string,
  method: string,
  pathAndQuery: string,
  personaHandle?: string | null,
  context?: LeaseMatchContext,
) => boolean

/**
 * Canonical host-assembled facts for a single Tier-3 approval evaluation (`R3-03`).
 * Built once from request structure + mutation classification so callers cannot drift on
 * `hostFloor`, `isStructuralMutation`, `mutationKind`, override carriers, or compression.
 */
export interface ApprovalRequestFacts {
  origin: string
  method: string
  effectiveMethod: string
  pathAndQuery: string
  personaHandle?: string | null
  bodyPreview?: string | null
  headers?: NonNullable<HeaderBag>
  hasMultipart: boolean
  multipartKind: MultipartRequestKind
  isRceProof: boolean
  isRaceBurst: boolean
  hasCompressedBody: boolean
  hasMethodOverride: boolean
  isStructuralMutation?: boolean
  mutationKind: RequestMutationKind
  hostFloor: ApprovalRiskLevel
  environmentMode?: EnvironmentMode | null
  confirmedGraphqlEndpoints?: readonly string[]
}

export interface Tier3ApprovalEvaluation {
  decision: ApprovalDecisionKind
  decidedBy: ApprovalDecidedBy
  riskLevel: ApprovalRiskLevel
  reason: string
  hostFloor: ApprovalRiskLevel
  /** @deprecated Model-judge audit columns, never set any more; read only by the run-actor approval coordinator. */
  originalJudgeDecision?: ApprovalDecisionKind
  /** @deprecated See {@link Tier3ApprovalEvaluation.originalJudgeDecision}. */
  originalRiskLevel?: ApprovalRiskLevel | null
  /** @deprecated See {@link Tier3ApprovalEvaluation.originalJudgeDecision}. */
  failSafe?: boolean
  /** @deprecated See {@link Tier3ApprovalEvaluation.originalJudgeDecision}. */
  failSafeReason?: ApprovalFailSafeReason
}

const RISK_LEVEL_RANK: Record<ApprovalRiskLevel, number> = {
  low: 0,
  medium: 1,
  high: 2,
}

export function maxApprovalRiskLevel(
  a: ApprovalRiskLevel,
  b: ApprovalRiskLevel,
): ApprovalRiskLevel {
  return RISK_LEVEL_RANK[a] >= RISK_LEVEL_RANK[b] ? a : b
}
