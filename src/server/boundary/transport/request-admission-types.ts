/**
 * Request admission public types (split from `request-admission.ts`; re-exported by the facade).
 */
import type { ApprovalPolicy, CapabilityTier } from '../../../domain.ts'
import type { AuthMutation } from '../../../replay-spec.ts'
import type { EnvironmentMode, ScopeHook, ScopeSurface } from '../../core/scope/policy.ts'
import type { ConfigEnv } from '../../core/config/index.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { AdmissionGrant } from './request-admission.ts'
import type { MultipartBodyPart, StateChangeApprovalContext } from './approval-judge.ts'
import type { BrokerHopCustody } from './approval-judge-state-change.ts'
import type { RuntimeHostExecMint } from '../../core/ports/kovo-scan-runtime-http.ts'
import type { AdmittedRequestTarget } from './admitted-request-target.ts'
import type { AdmittedUploadBody } from './admitted-upload-body.ts'

/** Internal redirect callback used by the broker to enforce the current effective scope policy. */
export type AdmissionScopeHopValidator = (url: URL, redirectHop: boolean) => AdmissionDecision

export type SyntheticAuthMutation =
  | { kind: 'synthetic_invalid_bearer' }
  | { kind: 'synthetic_invalid_api_key'; headerName?: string }

export type BrokerAuthMutation = AuthMutation | SyntheticAuthMutation

export type AdmissionTier = 'offline' | 'passive' | 'supervised' | 'autonomous'
export type AdmissionOutcome = 'allow' | 'deny' | 'require_approval'

export type AdmissionRequestKind = 'http' | 'browser' | 'websocket' | 'public_root' | 'dns' | 'tls'

export type AdmissionReasonCode =
  | 'allowed'
  | 'allowed_read_only'
  | 'allowed_graphql_readonly'
  | 'allowed_environment_contract'
  | 'allowed_approval_lease'
  | 'allowed_sandbox_allowlist'
  | 'allowed_state_change_approved'
  | 'allowed_local_lab'
  | 'kill_switch_active'
  | 'tier_offline'
  | 'tier_insufficient'
  | 'malformed_origin'
  | 'malformed_path'
  | 'origin_escape'
  | 'url_fragment_forbidden'
  | 'protocol_not_allowed'
  | 'port_not_allowed'
  | 'query_not_allowed'
  | 'out_of_scope'
  | 'origin_role_restricted'
  | 'auth_origin_active_probe'
  | 'asset_origin_active_probe'
  | 'readonly_environment'
  | 'staging_denylist'
  | 'staging_untagged_mutation'
  | 'explicit_denylist'
  | 'destructive_payload'
  | 'webshell_signature'
  | 'forbidden_header'
  | 'invalid_header'
  | 'conflicting_body_multipart'
  | 'persona_required'
  | 'local_lab_redirect_escape'
  | 'approval_required'
  | 'shared_recon_destructive_refused'
  | 'budget_exhausted'
  | 'rate_limited'
  | 'missing_grant'

export type RequestMutationKind =
  | 'read_only_http'
  | 'graphql_readonly_query'
  | 'graphql_mutation_or_unverified'
  | 'jsonrpc_mutation'
  | 'jsonrpc_destructive'
  | 'jsonrpc_malformed'
  | 'http_mutation'
  | 'multipart_upload'
  | 'compressed_mutation'

export interface RequestMutationClassification {
  kind: RequestMutationKind
  /** R2-H-1: Effective HTTP verb including method-override headers and `_method` carriers. */
  effectiveMethod: string
  /** R2-H-1: True when any method-override header or `_method` query/form/JSON field is present. */
  hasMethodOverride: boolean
  /** R3-H-1(b): True when the request body exceeds the 64 KiB deterministic classification window. */
  hasOverCapBody: boolean
  /** R3-H-1(b): True when the request body could not be completely parsed/scanned for method overrides. */
  overrideScanIncomplete: boolean
  /** R3-H-1(b): Authoritative override-risk flag (explicit override, over-cap body, compressed, or unscannable). */
  hasOverrideRisk: boolean
  /** R2-H-1: Override carrier names when `hasMethodOverride` is true. */
  methodOverrideCarriers?: string[]
  isReadOnly: boolean
  isVerifiedGraphqlRead: boolean
  isStateChanging: boolean
  isStructuralMutation: boolean
  hasMultipart: boolean
  hasCompressedBody: boolean
  isJsonRpc: boolean
  jsonRpcMethods?: string[]
}

export interface AdmissionRequest {
  kind?: AdmissionRequestKind | undefined
  origin: string
  method?: string | undefined
  pathAndQuery?: string | undefined
  /** The sender follows no redirect of this request: only then may a local-lab target be `ambiguous`. */
  singleHop?: boolean | undefined
  headers?: HeaderBag
  body?: string | undefined
  multipartParts?: readonly MultipartBodyPart[] | undefined
  /** The raw binary body whose latin1 view `body` is (canonical base64). */
  bodyBase64?: string | undefined
  /** Host-minted evaluation challenges the request carries (`RuntimeHttpRequest.execMints`). */
  execMints?: readonly RuntimeHostExecMint[] | undefined
  personaHandle?: string | null | undefined
  authMutation?: BrokerAuthMutation | undefined
  scopeHook?: ScopeHook | null | undefined
  surface?: ScopeSurface | undefined
  redirectHop?: boolean | undefined
  isRaceBurst?: boolean | undefined
  /** Override query allowance (false for passive root discovery). Defaults to true. */
  allowQuery?: boolean | undefined
  /** Validate caller-supplied headers against forbidden/control-char rules. Defaults to true. */
  checkCallerHeaders?: boolean | undefined
  /** WebSocket-specific outbound inputs checked against the destructive denylist. */
  wsSendMessages?: readonly string[] | undefined
  wsOriginHeader?: string | undefined
  wsSubprotocols?: readonly string[] | undefined
  /** Canonical lower-case header map produced once by admission validation. */
  normalizedHeaders?: HeaderBag
  /** Optional semantic or numeric tier override for standalone evaluation. */
  tierOverride?: CapabilityTier | AdmissionTier | undefined
  /** H-3: Optional per-request confirmed GraphQL endpoints list. */
  confirmedGraphqlEndpoints?: readonly string[] | undefined
  /**
   * Q4: Optional run-scoped predicate returning true ONLY when the exact SHA-256 digest of a
   * caller-supplied `Authorization: Bearer` token was observed in an in-scope non-privileged
   * exchange response during the same run (and is never a Vault secret).
   */
  isAuthorizedEphemeralBearer?: ((tokenDigestSha256: string) => boolean) | undefined
  /**
   * C92 M4: run-scoped predicate returning true ONLY when the SHA-256 of a caller-presented SIGNED compact JWS (or
   * another credential) is a host derivation recorded in the broker's derivation ledger (and never a persona custody
   * value). Absent = every signed caller JWS is denied.
   */
  isLedgerDerivedJws?: ((jwsSha256: string) => boolean) | undefined
  /**
   * `(run, round, fork, origin)`-scoped predicate returning true ONLY when the SHA-256 of a caller-presented
   * `Authorization` credential is a captured non-vault artifact digest the host registered for this request's run, round
   * (`egress.roundId`), fork and origin (`RequestBroker.registerRedeemedTokenDigests`). Absent = no redemption.
   */
  isRedeemedToken?: ((tokenDigestSha256: string) => boolean) | undefined
  /**
   * Whether a caller header value is a persona vault secret, whatever the header's name (`vaultHeaderGuard`). Absent = the
   * request's vault values were put there by the host or a page's own sign-in, not a script.
   */
  isVaultSecretValue?: ((headerValue: string) => boolean) | undefined
  runId?: string | undefined
  assignmentId?: string | undefined
  /**
   * Host-only hop custody read by the local-lab recon guard (Tier-2 POST default and Tier-3 approval context): every
   * broker HTTP admission, h1 redirect targets included, is built by `toAdmissionRequest` and carries its required
   * `BrokerHttpRequest.hopCustody`; absent only on scope-hop and WebSocket admissions.
   */
  hopCustody?: BrokerHopCustody | undefined
}

export interface AdmissionDecision {
  outcome: AdmissionOutcome
  allowed: boolean
  reason: string
  reasonCode: AdmissionReasonCode
  matchedRule: string | null
  effectiveTier: AdmissionTier
  capabilityTier: CapabilityTier
  normalizedMethod: string
  normalizedOrigin: string | null
  normalizedPath: string
  /** The classified request target of an admitted HTTP request. */
  target?: AdmittedRequestTarget
  /** What an admitted HTTP request uploads. */
  uploadBody?: AdmittedUploadBody
  localLab?: boolean
  parsedUrl?: URL
  classification?: RequestMutationClassification
  normalizedHeaders?: HeaderBag
  /** Q4: True when a caller-supplied Authorization header passed via provenance-bound ephemeral digest match. */
  ephemeralObservedAuth?: boolean
  approvalContext?: StateChangeApprovalContext
  retryAfterMs?: number
}

export interface AdmissionBudgetContext {
  origin: string
  method: string
  pathAndQuery: string
  effectiveTier: AdmissionTier
  capabilityTier: CapabilityTier
  kind: AdmissionRequestKind
  weight: number
  runId?: string
  assignmentId?: string
}

export interface AdmissionRateLimitContext extends AdmissionBudgetContext {
  maxRpsPerOrigin?: number
}

/** Admission denials meaning "capacity spent / throttled" (budget + rate-limit hooks), not a policy refusal. */
export type AdmissionBudgetReasonCode = Extract<
  AdmissionReasonCode,
  'budget_exhausted' | 'rate_limited'
>

export type AdmissionHookResult =
  | { allowed: true }
  | {
      allowed: false
      reasonCode?: AdmissionBudgetReasonCode
      reason: string
      retryAfterMs?: number
    }

export interface AdmissionExplicitDenylist {
  origins?: readonly string[]
  pathPrefixes?: readonly string[]
}

export interface RequestAdmissionEngineOptions {
  grantLookup?: (request: AdmissionRequest) => AdmissionGrant | null | undefined
  budgetCheck?: (ctx: AdmissionBudgetContext) => AdmissionHookResult
  rateLimitCheck?: (ctx: AdmissionRateLimitContext) => AdmissionHookResult
  killSwitchCheck?: (tenantId: string | null) => { active: boolean; reason?: string }
  explicitDenylist?: AdmissionExplicitDenylist
  scopeHopValidator?: AdmissionScopeHopValidator
  env?: ConfigEnv
}

export interface GrantApprovalDegradation {
  kind: 'admission.env_mode_lookup_degraded'
  runId: string
  error: string
}

export interface GrantApprovalContext {
  effectivePolicy: ApprovalPolicy | undefined
  liveEnvironmentMode: EnvironmentMode | undefined
  explicitEnvironmentMode: boolean
  degradation?: GrantApprovalDegradation
}

export interface ValidateCallerHeadersOptions {
  allowSelfMintedBearer?: boolean
  allowSyntheticInvalidProbe?: boolean
  isAuthorizedEphemeralBearer?: (tokenDigestSha256: string) => boolean
  isLedgerDerivedJws?: (jwsSha256: string) => boolean
  isRedeemedToken?: (tokenDigestSha256: string) => boolean
  isVaultSecretValue?: (headerValue: string) => boolean
}

export interface JsonRpcInspection {
  isJsonRpc: boolean
  malformed: boolean
  methods: string[]
  hasDestructiveMethod: boolean
  hasMutationMethod: boolean
}

/**
 * `matchedRule` of an explicit-denylist hit on one path prefix (the origin stays reachable). Every other
 * `explicit_denylist` rule (`explicit_denylist:origin:<origin>`, redirect-hop `explicit_denylist`) is origin-wide or
 * unscoped, so callers that keep walking an origin past a denial must match this exact rule and fail closed otherwise.
 */
export const EXPLICIT_DENYLIST_PATH_RULE = 'explicit_denylist:path'
