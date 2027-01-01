import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ApprovalPolicy, ApprovedEndpointPattern } from '../../../domain.ts'
import type { LlmJudgeProfile } from '../../core/ports/llm-judge.ts'
import type { LlmSpendMeter } from '../../core/ports/llm-spend.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { NamedSecret } from '../../redact.ts'
import { detectMethodOverride } from '../../core/scope/policy.ts'
import type { EnvironmentMode } from '../../core/scope/policy.ts'
import type {
  ApprovalLeaseAuthorizer,
  ApprovalPolicyMode,
  ApprovalRequestFacts,
  ApprovalRiskLevel,
  Tier3ApprovalEvaluation,
} from './approval-judge-types.ts'
import { maxApprovalRiskLevel } from './approval-judge-types.ts'
import { NOT_DISPOSABLE_TARGET } from './run-disposable-objects.ts'
import { classifyRequestMutation } from './request-admission-mutation.ts'
import type { RequestMutationKind } from './request-admission-types.ts'
import {
  detectMultipartRequest,
  detectNonOverridableEscalationReason,
  detectRouteStructuralEscalationReason,
  hasCompressedContentEncoding,
} from './approval-judge-request-shape.ts'
import type { MultipartRequestKind } from './approval-judge-request-shape.ts'
import type {
  BrokerHopCustody,
  StateChangeApprovalContext,
  StateChangeApprovalLedger,
  SharedReconStateChangeRefusal,
  StateChangeAuthorizationVia,
} from './approval-judge-state-change.ts'
import { isLocalLabAutoApprovalOrigin, sharedReconStateChangeRefusal } from './approval-judge-stages.ts'

// Facade over the state-change authorization sub-modules
// (`approval-judge-{types,request-shape,state-change,stages}.ts`).
export type { ApprovalPolicy, ApprovedEndpointPattern }
export {
  matchesApprovedEndpointPattern,
  normalizeApprovalPathPattern,
} from '../../approval-pattern.ts'
export type {
  ApprovalDecidedBy,
  ApprovalDecisionKind,
  ApprovalLeaseAuthorizer,
  ApprovalRequestFacts,
  ApprovalRiskLevel,
  Tier3ApprovalEvaluation,
} from './approval-judge-types.ts'
export { detectMultipartRequest, MAX_KEYWORD_SCAN_CHARS } from './approval-judge-request-shape.ts'
export type { MultipartRequestKind } from './approval-judge-request-shape.ts'
export {
  buildStateChangeFingerprint,
  computeStateChangeBodyHash,
  STATE_CHANGE_APPROVAL_TTL_MS,
  StateChangeApprovalLedger,
} from './approval-judge-state-change.ts'
export type {
  MultipartBodyPart,
  StateChangeApprovalContext,
  ScopedStateChangeGrantInput,
  StateChangeFingerprintInput,
} from './approval-judge-state-change.ts'
export { isLocalLabAutoApprovalOrigin } from './approval-judge-stages.ts'

/** What the run-actor approval coordinator hands over with one request. */
export interface Tier3ApprovalInput {
  policy: ApprovalPolicyMode
  origin: CanonicalOrigin
  method: string
  pathAndQuery: string
  environment: 'public' | 'local-lab'
  facts: ApprovalRequestFacts
  scopeRevision: number
  personaHandle: string | null
  rationale: string
  bodyPreview: string | null
  headers: HeaderBag
  hasMultipart: boolean
  isRceProof: boolean | undefined
  isRaceBurst: boolean | undefined
  hasCompressedBody: boolean
  hostFloor: ApprovalRiskLevel
  isStructuralMutation: boolean | undefined
  mutationKind: RequestMutationKind
  leaseAuthorizes: ApprovalLeaseAuthorizer | undefined
  profiles: readonly LlmJudgeProfile[]
  signal: AbortSignal
  secrets: readonly NamedSecret[]
  spend: LlmSpendMeter
}

/**
 * Assemble canonical host-derived approval facts once for every `authorizeStateChange` caller (`R3-03`).
 */
export function buildApprovalRequestFacts(input: {
  origin: CanonicalOrigin
  method: string
  pathAndQuery: string
  personaHandle?: string | null | undefined
  bodyPreview?: string | null | undefined
  headers?: HeaderBag
  hasMultipart?: boolean | undefined
  multipartKind?: MultipartRequestKind | undefined
  isRceProof?: boolean | undefined
  isRaceBurst?: boolean | undefined
  hasCompressedBody?: boolean | undefined
  hasMethodOverride?: boolean | undefined
  effectiveMethod?: string | undefined
  isStructuralMutation?: boolean | undefined
  /** Canonical `classifyRequestMutation` kind (`request-admission-mutation.ts`); the sole JSON-RPC/GraphQL risk source. */
  mutationKind: RequestMutationKind
  hostFloor?: ApprovalRiskLevel | undefined
  environmentMode?: EnvironmentMode | null | undefined
  confirmedGraphqlEndpoints?: readonly string[] | undefined
}): ApprovalRequestFacts {
  const method = (input.method || 'GET').toUpperCase()
  const pathAndQuery = input.pathAndQuery || '/'
  const override = detectMethodOverride({
    method,
    pathAndQuery,
    ...(input.headers != null ? { headers: input.headers } : {}),
    body: input.bodyPreview ?? null,
  })
  const hasMethodOverride = Boolean(input.hasMethodOverride) || override.hasOverride
  const effectiveMethod = (input.effectiveMethod ?? override.effectiveMethod).toUpperCase()
  const multipartKind = input.multipartKind ?? detectMultipartRequest({
    headers: input.headers,
    hasMultipart: input.hasMultipart,
    bodyPreview: input.bodyPreview ?? null,
  })
  const hasMultipart = Boolean(input.hasMultipart) || multipartKind !== 'none'
  const hasCompressedBody = Boolean(input.hasCompressedBody) || hasCompressedContentEncoding(input.headers)
  const derivedHostFloor = computeHostApprovalRiskFloor({
    method,
    pathAndQuery,
    personaHandle: input.personaHandle ?? null,
    bodyPreview: input.bodyPreview ?? null,
    headers: input.headers,
    hasMultipart,
    isRceProof: Boolean(input.isRceProof),
    isRaceBurst: Boolean(input.isRaceBurst),
    hasCompressedBody,
    hasMethodOverride,
    isStructuralMutation: input.isStructuralMutation,
    mutationKind: input.mutationKind,
  })
  const hostFloor = input.hostFloor
    ? maxApprovalRiskLevel(input.hostFloor, derivedHostFloor)
    : derivedHostFloor

  return {
    origin: input.origin,
    method,
    effectiveMethod,
    pathAndQuery,
    personaHandle: input.personaHandle ?? null,
    bodyPreview: input.bodyPreview ?? null,
    ...(input.headers != null ? { headers: input.headers } : {}),
    hasMultipart,
    multipartKind,
    isRceProof: Boolean(input.isRceProof),
    isRaceBurst: Boolean(input.isRaceBurst),
    hasCompressedBody,
    hasMethodOverride,
    ...(input.isStructuralMutation !== undefined ? { isStructuralMutation: input.isStructuralMutation } : {}),
    mutationKind: input.mutationKind,
    hostFloor,
    ...(input.environmentMode !== undefined ? { environmentMode: input.environmentMode } : {}),
    ...(input.confirmedGraphqlEndpoints !== undefined
      ? { confirmedGraphqlEndpoints: input.confirmedGraphqlEndpoints }
      : {}),
  }
}

/**
 * The local-lab recon guard by host-stamped hop custody (exhaustive over `BrokerHopCustody`): only a `shared_explore` hop
 * runs the non-destructive predicate; `isolated_prove` and `isolated_fork_explore` (a disposable `S_0` fork universe)
 * never touch the shared seeded state, nor does a host-owned `host_choreography` send; a context without custody (a
 * non-broker approval check: every broker hop carries one) keeps the guard off.
 */
function localLabCustodyRefusal(
  custody: BrokerHopCustody | undefined,
  sharedRecon: () => SharedReconStateChangeRefusal | null,
): SharedReconStateChangeRefusal | null {
  if (custody === undefined) return null
  switch (custody) {
    case 'shared_explore':
      return sharedRecon()
    case 'isolated_prove':
    case 'isolated_fork_explore':
    case 'host_choreography':
      return null
    default:
      return assertNever(custody, 'BrokerHopCustody')
  }
}

/**
 * Single authorization decision for a Tier-3 state change: approved only by the local-lab rule (under the hop's
 * custody) or by an exact single-use fingerprint the operator just approved.
 *
 * `localLabAutoApproval` must be derived by the caller from the project environment, the
 * capability tier, the approval policy, and `isLocalLabAutoApprovalOrigin(origin)`; this helper
 * never infers lab authorization from the origin alone.
 */
export function authorizeStateChange(input: {
  origin: CanonicalOrigin
  method: string
  pathAndQuery: string
  runId?: string | undefined
  scopeRevision?: number | undefined
  context?: StateChangeApprovalContext | null | undefined
  facts?: ApprovalRequestFacts | undefined
  /** @deprecated Durable leases are retired: never read, so it can never approve. Goes with its last callers. */
  leaseAuthorizes?: ApprovalLeaseAuthorizer | undefined
  ledger?: StateChangeApprovalLedger | undefined
  localLabAutoApproval?: boolean | undefined
  now?: number | undefined
}): {
  approved: boolean
  via: StateChangeAuthorizationVia
  refusal?: SharedReconStateChangeRefusal
} {
  const context = input.context
  const factsOf = (ctx: StateChangeApprovalContext): ApprovalRequestFacts =>
    input.facts ?? buildApprovalRequestFacts({
      origin: input.origin,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      personaHandle: ctx.personaHandle ?? null,
      bodyPreview: ctx.body ?? null,
      headers: ctx.headers,
      hasMultipart: ctx.hasMultipart,
      multipartKind: ctx.multipartKind,
      isRceProof: ctx.isRceProof,
      isRaceBurst: ctx.isRaceBurst,
      hasCompressedBody: ctx.hasCompressedBody,
      hasMethodOverride: ctx.hasMethodOverride,
      effectiveMethod: ctx.effectiveMethod,
      isStructuralMutation: ctx.isStructuralMutation,
      mutationKind: ctx.mutationKind ?? classifyRequestMutation({
        origin: input.origin,
        method: input.method,
        pathAndQuery: input.pathAndQuery,
        body: ctx.body ?? null,
        headers: ctx.headers,
        confirmedGraphqlEndpoints: ctx.confirmedGraphqlEndpoints,
      }).kind,
      hostFloor: ctx.hostFloor,
      environmentMode: ctx.environmentMode,
      confirmedGraphqlEndpoints: ctx.confirmedGraphqlEndpoints,
    })
  if (input.localLabAutoApproval) {
    // A shared explore/recon hop never destroys the seeded world state; an isolated prove round or an explore hop on
    // a disposable `S_0` fork universe stays unrestricted.
    const refusal = context
      ? localLabCustodyRefusal(context.hopCustody, () =>
          sharedReconStateChangeRefusal(
            input.origin,
            factsOf(context),
            input.pathAndQuery,
            context.disposableTarget ?? NOT_DISPOSABLE_TARGET,
          ),
        )
      : null
    return refusal
      ? { approved: false, via: 'local_lab_recon_refused', refusal }
      : { approved: true, via: 'local_lab' }
  }

  if (context && input.ledger) {
    const consumed = input.ledger.consume({
      runId: input.runId,
      origin: input.origin,
      method: input.method,
      pathAndQuery: input.pathAndQuery,
      scopeRevision: input.scopeRevision,
      personaHandle: context.personaHandle ?? null,
      bodyHash: context.bodyHash,
      body: context.body,
      headers: context.headers,
      headersDigest: context.headersDigest,
      hasMultipart: context.hasMultipart,
      multipartKind: context.multipartKind,
      hasCompressedBody: context.hasCompressedBody,
      hasMethodOverride: context.hasMethodOverride,
      isRaceBurst: context.isRaceBurst,
      isRceProof: context.isRceProof,
      assignmentId: context.assignmentId,
    }, input.now)
    if (consumed) return { approved: true, via: 'one_shot' }
  }

  return { approved: false, via: 'none' }
}

/**
 * Host-derived minimum approval risk floor (`R2-01`) computed strictly from host-inspected
 * request structure (`classifyRequestMutation` signals: `isStructuralMutation`, `jsonrpc_destructive`,
 * method/body). Path vocabulary never lifts the floor (B5-1): the retired English path-token
 * floor blocked `/roles`, `/invites`, `/permissions`, `/admin` under `auto_review`.
 *
 * Shared by `RequestAdmissionEngine` and the worker approval facts.
 */
export function computeHostApprovalRiskFloor(input: {
  method: string
  pathAndQuery: string
  personaHandle?: string | null | undefined
  bodyPreview?: string | null | undefined
  headers?: HeaderBag
  hasMultipart?: boolean | undefined
  isRceProof?: boolean | undefined
  isRaceBurst?: boolean | undefined
  hasCompressedBody?: boolean | undefined
  hasMethodOverride?: boolean | undefined
  isStructuralMutation?: boolean | undefined
  mutationKind: RequestMutationKind
}): ApprovalRiskLevel {
  const method = (input.method || 'GET').toUpperCase()
  const pathAndQuery = input.pathAndQuery || '/'
  if (
    input.isStructuralMutation === true ||
    input.mutationKind === 'jsonrpc_destructive' ||
    input.mutationKind === 'jsonrpc_malformed' ||
    input.mutationKind === 'multipart_upload' ||
    input.mutationKind === 'compressed_mutation' ||
    Boolean(detectNonOverridableEscalationReason({
      method,
      pathAndQuery,
      bodyPreview: input.bodyPreview,
      headers: input.headers,
      hasMultipart: input.hasMultipart,
      isRceProof: input.isRceProof,
      isRaceBurst: input.isRaceBurst,
      hasCompressedBody: input.hasCompressedBody,
      hasMethodOverride: input.hasMethodOverride,
    })) ||
    Boolean(detectRouteStructuralEscalationReason({
      method,
      pathAndQuery,
      bodyPreview: input.bodyPreview,
      headers: input.headers,
      hasMultipart: input.hasMultipart,
    }))
  ) {
    return 'high'
  }

  if (input.mutationKind === 'jsonrpc_mutation' || input.mutationKind === 'graphql_mutation_or_unverified') {
    return 'medium'
  }

  return 'low'
}

/**
 * @deprecated Deterministic seam for the run-actor approval coordinator, its only caller; it goes with that caller.
 * A lab origin of a local-lab project is approved, as `authorizeStateChange` does, unless the operator chose to approve
 * every write (`strict`). Everything else asks the operator. No model call, lease or environment contract decides.
 */
export function evaluateTier3Approval(
  input: Tier3ApprovalInput,
): Tier3ApprovalEvaluation {
  const { hostFloor } = input.facts
  if (
    input.environment === 'local-lab' &&
    input.policy !== 'strict' &&
    isLocalLabAutoApprovalOrigin(input.origin)
  ) {
    return {
      decision: 'approve',
      decidedBy: 'auto-review:local-lab',
      riskLevel: 'medium',
      hostFloor,
      reason:
        'Authorized local-lab auto-approval for loopback/lab-internal origin (broker destructive-payload, webshell, ' +
        'SSRF metadata and RPS invariants still enforced).',
    }
  }
  return {
    decision: 'escalate_human',
    decidedBy: 'operator',
    riskLevel: maxApprovalRiskLevel(hostFloor, 'medium'),
    hostFloor,
    reason: 'This state change needs your approval.',
  }
}
