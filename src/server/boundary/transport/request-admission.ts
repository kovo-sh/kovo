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
 *      `sandboxWriteAllowlist` / durable lease matching;
 *   d. Request budget & rate-limit admission hooks.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import type { ApprovalPolicy, ApprovedEndpointPattern, CapabilityTier } from '../../../domain.ts'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { LeaseMatchContext } from '../../approval-pattern.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import { admitRequest } from './request-admission-admit.ts'
import type { AdmitInternalOptions } from './request-admission-admit-stages.ts'
import { admitScopeHop } from './request-admission-engine-base.ts'
import type { AdmissionEngineCore, ScopeHopOptions } from './request-admission-engine-base.ts'
import type {
  AdmissionDecision,
  AdmissionRequest,
  AdmissionTier,
  RequestAdmissionEngineOptions,
} from './request-admission-types.ts'
import type { StateChangeApprovalContext } from './approval-judge.ts'
import type { SharedReconStateChangeRefusal } from './approval-judge-state-change.ts'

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
  authorizationCredentialOf,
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
    origin: CanonicalOrigin,
    method: string,
    pathAndQuery: string,
    context?: StateChangeApprovalContext,
  ) => StateChangeDecision
}

/**
 * Typed Tier-3 state-change decision returned by every grant approver. A local-lab shared explore/recon hop's destructive
 * write is a typed refusal (`shared_recon_destructive_refused`, admission `deny` + isolated-prove guidance), never the
 * operator-approval prompt; every other denial stays fail-closed as `tier3_approval_required`.
 */
export type StateChangeDecision =
  | { readonly kind: 'approved' }
  | {
      readonly kind: 'denied'
      readonly reason: 'shared_recon_destructive_refused'
      readonly message: string
    }
  | {
      readonly kind: 'denied'
      readonly reason: 'tier3_approval_required'
      readonly message: string
    }

export const STATE_CHANGE_APPROVED: StateChangeDecision = Object.freeze({ kind: 'approved' })

/** Fail-closed Tier-3 denial: the request needs an operator approval (lease, single-use grant, or yolo policy). */
export function tier3ApprovalRequired(
  origin: CanonicalOrigin,
  method: string,
  pathAndQuery: string,
  context?: StateChangeApprovalContext,
): StateChangeDecision {
  const shownMethod = context?.effectiveMethod ?? method.toUpperCase()
  return {
    kind: 'denied',
    reason: 'tier3_approval_required',
    message: `Tier 3 operator approval required for ${shownMethod} ${origin}${pathAndQuery}`,
  }
}

/**
 * The isolated re-send a shared-explore refusal may recommend: `prove_or_fork` when the run binds a lab fork universe
 * (`kovo.fork()` can check out a copy of `S_0`), `prove_only` when it cannot (no lab runner / unforkable target).
 */
export type ReconIsolatedAlternative = 'prove_or_fork' | 'prove_only'

function isolatedAlternativeHint(alternative: ReconIsolatedAlternative): string {
  switch (alternative) {
    case 'prove_or_fork':
      return '`kovo-run --prove` round or a `kovo.fork()` probe fork'
    case 'prove_only':
      return '`kovo-run --prove` round'
    default:
      return assertNever(alternative)
  }
}

/** Typed local-lab shared-explore refusal carrying the isolated-prove guidance the worker acts on. */
export function sharedReconDestructiveRefused(
  method: string,
  pathAndQuery: string,
  refusal: SharedReconStateChangeRefusal,
  alternative: ReconIsolatedAlternative,
): StateChangeDecision {
  return {
    kind: 'denied',
    reason: 'shared_recon_destructive_refused',
    message:
      `${refusal.code}: destructive DELETE/state-change probes are disallowed in shared explore ` +
      `(${method.toUpperCase()} ${pathAndQuery} is ${refusal.eligibilityCode}). Re-send it inside an isolated ` +
      `${isolatedAlternativeHint(alternative)} so the seeded world state survives recon. In local-lab explore, ` +
      'a DELETE/PATCH of an object this run freshly POST-created (its ID read from the create response) is admitted.',
  }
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
   * Set `evaluateConsumingHooks: false` internally (static pre-flight) to run all static
   * checks without consuming single-use approval grants or incrementing lease counters.
   */
  admit(
    request: AdmissionRequest,
    grantArg?: AdmissionGrant,
    internalOptions: AdmitInternalOptions = {},
  ): AdmissionDecision {
    return admitRequest(this.core, request, grantArg, internalOptions)
  }

  /** Non-consuming URL & scope check for redirect hops and passive root hops. */
  admitScopeHop(url: URL, grant: AdmissionGrant, options?: ScopeHopOptions): AdmissionDecision {
    return admitScopeHop(this.core, url, grant, options)
  }
}

export const defaultRequestAdmissionEngine = new RequestAdmissionEngine()
