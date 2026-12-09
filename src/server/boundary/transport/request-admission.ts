/**
 * Single Canonical RequestAdmissionEngine (Option 2 — Move 3).
 *
 * Pure, stateless (except optional pluggable grant/budget/rate-limit/kill-switch lookup interfaces)
 * admission authority shared by BOTH `RequestBroker` (`broker.ts`) and `VerifyRpcServer`
 * (`verify-rpc.ts`). Consolidates:
 *   a. Target origin/scope + explicit denylist + destructive payload / header checks;
 *   b. Method + GraphQL + JSON-RPC mutation/destructive classification (strict parser from H-3,
 *      never regex-only);
 *   c. Tier (`offline` / `passive` / `supervised` / `autonomous`) + approval policy + `Grant` /
 *      `sandboxWriteAllowlist` / durable lease matching (including H-4 per-target batch validation);
 *   d. Request budget & rate-limit admission hooks.
 */
import type { ApprovalPolicy, ApprovedEndpointPattern, CapabilityTier } from '../../../domain.ts'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { RequestAdmissionAdmitBase } from './request-admission-admit.ts'
import type { RequestAdmitHost } from './request-admission-admit-stages.ts'
import { classifyRequestMutation } from './request-admission-mutation.ts'
import type { AdmissionDecision, AdmissionRequest, AdmissionTier } from './request-admission-types.ts'
import type { StateChangeApprovalContext } from './approval-judge.ts'

export type {
  AdmissionBudgetContext,
  AdmissionBudgetReasonCode,
  AdmissionDecision,
  AdmissionExplicitDenylist,
  AdmissionHookResult,
  AdmissionOutcome,
  AdmissionRateLimitContext,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionScopeHopValidator,
  AdmissionTier,
  BatchAdmissionDecision,
  BrokerAuthMutation,
  GrantApprovalContext,
  GrantApprovalDegradation,
  JsonRpcInspection,
  RequestAdmissionEngineOptions,
  RequestMutationClassification,
  RequestMutationKind,
  SyntheticAuthMutation,
  ValidateCallerHeadersOptions,
} from './request-admission-types.ts'
export {
  FORBIDDEN_CALLER_HEADERS,
  SYNTHETIC_INVALID_API_KEY_PREFIX,
  SYNTHETIC_INVALID_BEARER_PREFIX,
  SYNTHETIC_INVALID_BEARER_SENTINEL,
  extractBearerTokenDigest,
  isSelfMintedBearer,
  isSyntheticAuthMutation,
  isSyntheticInvalidBearerHeader,
  isValidHttpToken,
  isValidWebsocketSubprotocol,
  resolveSyntheticApiKeyHeaderName,
  validateCallerHeaders,
} from './request-admission-headers.ts'
export { classifyRequestMutation, inspectJsonRpcPayload } from './request-admission-mutation.ts'
export {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isDurableRouteLeaseEligible,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isPortAllowed,
  isSafeAdmissionUrl,
  matchesSandboxWriteAllowlist,
  operatorApprovedPorts,
  resolveGrantApprovalContext,
} from './request-admission-scope.ts'

// Facade-resident by design (path-keyed ratchets): `admit` (size baseline; a thin method over the staged
// `RequestAdmissionAdmitBase.admitWith` pipeline), `AdmissionGrant` (security-optional baseline),
// `hasDestructiveContent` (clone baseline) and its DoS bounds. Sub-modules reach them only via `RequestAdmitHost`
// and the abstract `RequestAdmissionEngineBase.hasDestructiveContent`. The strict JSON-RPC mutation classifier lives
// in the leaf `request-admission-mutation.ts` so the approval judge shares it without an import cycle.
export const MAX_ADMISSION_PATH_LENGTH = 8192

/** Structural subset of `Grant` required for pure admission evaluation (no circular imports). */
export interface AdmissionGrant {
  origin?: string
  tier?: CapabilityTier | AdmissionTier
  maxRpsPerOrigin?: number
  getMaxRpsPerOrigin?: () => number
  allowLocalLab?: boolean
  sandboxWriteAllowlist?: readonly ApprovedEndpointPattern[]
  allowedPorts?: readonly number[]
  /** H-3: Host-confirmed GraphQL endpoints for read-only GraphQL exceptions. */
  confirmedGraphqlEndpoints?: readonly string[]
  canRead: (origin: string) => boolean
  scopePolicy?: ScopePolicy
  approvalPolicy?: ApprovalPolicy
  tenantId?: string
  storage?: unknown
  approvalLeases?: (
    origin: string,
    method: string,
    pathAndQuery: string,
    personaHandle?: string | null,
    context?: LeaseMatchContext,
  ) => boolean
  isStateChangeApproved?: (
    origin: string,
    method: string,
    pathAndQuery: string,
    context?: StateChangeApprovalContext,
  ) => boolean
}

export function hasDestructiveContent(text: string): boolean {
  if (containsDestructivePayload(text)) return true
  try {
    const decoded = decodeURIComponent(text.replaceAll('+', ' '))
    if (decoded !== text && containsDestructivePayload(decoded)) return true
  } catch {
    const plusDecoded = text.replaceAll('+', ' ')
    if (plusDecoded !== text && containsDestructivePayload(plusDecoded)) return true
  }
  return false
}


// ---------------------------------------------------------------------------
// RequestAdmissionEngine — sole outbound admission authority
// ---------------------------------------------------------------------------

/** Facade-pinned primitives the `admit` stages (`request-admission-admit*.ts`) screen and classify through. */
const REQUEST_ADMIT_HOST: RequestAdmitHost = Object.freeze({
  hasDestructiveContent,
  classifyRequestMutation,
  MAX_ADMISSION_PATH_LENGTH,
})

export class RequestAdmissionEngine extends RequestAdmissionAdmitBase {
  protected hasDestructiveContent(text: string): boolean {
    return hasDestructiveContent(text)
  }

  /**
   * Canonical single-request admission decision.
   *
   * Set `evaluateConsumingHooks: false` internally (during batch pre-flight) to run all static
   * checks without consuming single-use approval grants or incrementing lease counters.
   */
  admit(
    request: AdmissionRequest,
    grantArg?: AdmissionGrant,
    internalOptions: { evaluateConsumingHooks?: boolean; budgetWeight?: number } = {},
  ): AdmissionDecision {
    return this.admitWith(REQUEST_ADMIT_HOST, request, grantArg, internalOptions)
  }
}

export const defaultRequestAdmissionEngine = new RequestAdmissionEngine()
