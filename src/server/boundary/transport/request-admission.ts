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
import { admitRequest } from './request-admission-admit.ts'
import type { AdmitInternalOptions } from './request-admission-admit-stages.ts'
import { admitBatch, admitOrigin, admitScopeHop } from './request-admission-engine-base.ts'
import type {
  AdmissionEngineCore,
  BatchAdmitOptions,
  ScopeHopOptions,
} from './request-admission-engine-base.ts'
import type {
  AdmissionDecision,
  AdmissionRequest,
  AdmissionTier,
  BatchAdmissionDecision,
  RequestAdmissionEngineOptions,
} from './request-admission-types.ts'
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

// Facade-resident by design (path-keyed ratchets): `AdmissionGrant` (security-optional baseline),
// `hasDestructiveContent` (clone baseline) and its DoS bounds. Stage modules reach them only via
// `AdmissionEngineCore.host`. The strict JSON-RPC mutation classifier lives in the leaf
// `request-admission-mutation.ts` so the approval judge and the admit stages share it without an import cycle.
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

/** Sole outbound admission authority: one class over the staged admission functions (no inheritance chain). */
export class RequestAdmissionEngine {
  private readonly core: AdmissionEngineCore

  constructor(options: RequestAdmissionEngineOptions = {}) {
    this.core = Object.freeze({
      options,
      host: Object.freeze({ hasDestructiveContent, MAX_ADMISSION_PATH_LENGTH }),
    })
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
    internalOptions: AdmitInternalOptions = {},
  ): AdmissionDecision {
    return admitRequest(this.core, request, grantArg, internalOptions)
  }

  /** Origin-level admission (VerifyRpcServer `scopeOrigin` & capability URL injection). */
  admitOrigin(rawOrigin: string, grantArg?: AdmissionGrant): AdmissionDecision {
    return admitOrigin(this.core.options, rawOrigin, grantArg)
  }

  /** Non-consuming URL & scope check for redirect hops and passive root hops. */
  admitScopeHop(url: URL, grant: AdmissionGrant, options?: ScopeHopOptions): AdmissionDecision {
    return admitScopeHop(this.core, url, grant, options)
  }

  /** H-4 per-target batch / race-burst admission (non-consuming pre-flight, then per-target consuming pass). */
  admitBatch(
    requests: readonly AdmissionRequest[],
    grantArg?: AdmissionGrant,
    options?: BatchAdmitOptions,
  ): BatchAdmissionDecision {
    return admitBatch(this.core, (r, g, o) => this.admit(r, g, o), requests, grantArg, options)
  }
}

export const defaultRequestAdmissionEngine = new RequestAdmissionEngine()
