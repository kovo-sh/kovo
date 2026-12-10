/**
 * Origin / scope-hop / batch admission and budget hooks of `RequestAdmissionEngine` (`request-admission.ts`).
 * Plain functions over {@link AdmissionEngineCore}: the engine class is the only owner of state.
 */
import type { CapabilityTier } from '../../../domain.ts'
import {
  canonicalPathAndQuery,
  evaluateScopeRequest,
  hasUnsafeAdmissionPath,
  isRouteDenylisted,
  normalizeScopeOrigin,
  originRoleFor,
} from '../../core/scope/policy.ts'
import type { ScopePolicy } from '../../core/scope/policy.ts'
import {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isGrantedLoopbackOrigin,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isSafeAdmissionUrl,
  resolveGrantApprovalContext,
} from './request-admission-scope.ts'
import type {
  AdmissionBudgetContext,
  AdmissionDecision,
  AdmissionReasonCode,
  AdmissionRequest,
  AdmissionRequestKind,
  AdmissionTier,
  BatchAdmissionDecision,
  GrantApprovalContext,
  RequestAdmissionEngineOptions,
} from './request-admission-types.ts'
import type { AdmissionGrant } from './request-admission.ts'
import type { AdmitInternalOptions, RequestAdmitHost } from './request-admission-admit-stages.ts'
import { scopeDenialReasonCode } from './request-admission-admit-stages.ts'
import { isLocalLabRedirectTargetOrigin } from './approval-judge-stages.ts'

/** The engine's whole state: its options plus the facade-pinned screening primitives. */
export interface AdmissionEngineCore {
  readonly options: RequestAdmissionEngineOptions
  readonly host: RequestAdmitHost
}

/** Single-request admission (`RequestAdmissionEngine.admit`), injected into batch admission. */
export type AdmitFn = (
  request: AdmissionRequest,
  grant: AdmissionGrant,
  internalOptions: AdmitInternalOptions,
) => AdmissionDecision

export interface ScopeHopOptions {
  allowQuery?: boolean
  requireTargetRole?: boolean
  redirectHop?: boolean
  rawWirePath?: boolean
}

export interface BatchAdmitOptions {
  isRaceBurst?: boolean
  minSize?: number
  maxSize?: number
}

/** Grant scope policy with the live environment mode applied (the one derivation every stage shares). */
export function effectiveScopePolicyFor(
  grant: AdmissionGrant,
  approvalMeta: GrantApprovalContext,
): ScopePolicy | undefined {
  const policy = grant.scopePolicy
  const liveMode = approvalMeta.liveEnvironmentMode
  return policy && liveMode && liveMode !== policy.mode ? { ...policy, mode: liveMode } : policy
}

export function checkExplicitDenylist(
  options: RequestAdmissionEngineOptions,
  origin: string,
  pathAndQuery: string,
): { matchedRule: string; reason: string } | null {
  const denylist = options.explicitDenylist
  if (!denylist) return null
  if (denylist.origins?.length) {
    const normalizedTarget = normalizeScopeOrigin(origin) ?? origin
    for (const denied of denylist.origins) {
      const normDenied = normalizeScopeOrigin(denied) ?? denied
      if (normDenied === normalizedTarget) {
        return {
          matchedRule: `explicit_denylist:origin:${normDenied}`,
          reason: `Origin ${normalizedTarget} is explicitly denylisted.`,
        }
      }
    }
  }
  if (denylist.pathPrefixes?.length) {
    const pseudoPolicy: ScopePolicy = {
      mode: 'staging_isolated',
      targetOrigins: [origin],
      routeDenylist: denylist.pathPrefixes,
    }
    if (isRouteDenylisted(pseudoPolicy, pathAndQuery)) {
      return {
        matchedRule: 'explicit_denylist:path',
        reason: `Route ${pathAndQuery} is explicitly denylisted.`,
      }
    }
  }
  return null
}

/**
 * Origin-level admission check (used by VerifyRpcServer `scopeOrigin` & capability URL injection).
 * Enforces protocol (`http:` / `https:`), grant scope (including v6 `scopePolicy` auth/asset
 * roles), and engine-level explicit origin denylists.
 */
export function admitOrigin(
  options: RequestAdmissionEngineOptions,
  rawOrigin: string,
  grantArg?: AdmissionGrant,
): AdmissionDecision {
  const grant = grantArg ?? options.grantLookup?.({ origin: rawOrigin })
  const capabilityTier = admissionTierToCapabilityTier(grant?.tier)
  const effectiveTier = capabilityTierToAdmissionTier(capabilityTier)
  const deny = (
    reasonCode: AdmissionReasonCode,
    matchedRule: string,
    reason: string,
    normalizedOrigin: string | null,
  ): AdmissionDecision => ({
    outcome: 'deny',
    allowed: false,
    reason,
    reasonCode,
    matchedRule,
    effectiveTier,
    capabilityTier,
    normalizedMethod: 'GET',
    normalizedOrigin,
    normalizedPath: '/',
  })
  if (!grant) {
    return deny(
      'missing_grant',
      'grant_required',
      'No admission grant is configured for this request.',
      null,
    )
  }
  let url: URL
  try {
    url = new URL(rawOrigin)
  } catch {
    return deny('malformed_origin', 'origin_syntax', 'Target origin is malformed.', null)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    const reason = 'Destination protocol is outside the current assignment scope.'
    return deny('protocol_not_allowed', 'origin_protocol', reason, url.origin)
  }
  const denied = checkExplicitDenylist(options, url.origin, '/')
  if (denied) return deny('explicit_denylist', denied.matchedRule, denied.reason, url.origin)
  const effectiveScopePolicy = effectiveScopePolicyFor(grant, resolveGrantApprovalContext(grant))
  if (!isOriginInGrantScope(grant, url.origin, effectiveScopePolicy)) {
    return deny(
      'out_of_scope',
      'grant_scope',
      'Destination is outside the current assignment scope.',
      url.origin,
    )
  }
  return {
    outcome: 'allow',
    allowed: true,
    reason: 'Origin is inside the approved scope.',
    reasonCode: 'allowed',
    matchedRule: 'grant_scope',
    effectiveTier,
    capabilityTier,
    normalizedMethod: 'GET',
    normalizedOrigin: url.origin,
    normalizedPath: '/',
    parsedUrl: url,
    localLab: isLocalLabEnabled(grant, options.env),
  }
}

/**
 * Non-consuming URL & scope check for redirect hops and passive root hops.
 */
export function admitScopeHop(
  core: AdmissionEngineCore,
  url: URL,
  grant: AdmissionGrant,
  options: ScopeHopOptions = {},
): AdmissionDecision {
  const capabilityTier = admissionTierToCapabilityTier(grant.tier)
  const effectiveTier = capabilityTierToAdmissionTier(capabilityTier)
  const localLab = isLocalLabEnabled(grant, core.options.env)
  const normalizedOrigin = url.origin
  const fail = (
    reasonCode: AdmissionReasonCode,
    matchedRule: string,
    reason: string,
  ): AdmissionDecision => ({
    outcome: 'deny',
    allowed: false,
    reason,
    reasonCode,
    matchedRule,
    effectiveTier,
    capabilityTier,
    normalizedMethod: 'GET',
    normalizedOrigin,
    normalizedPath,
    localLab,
    parsedUrl: url,
    normalizedHeaders: {},
  })

  const allowRawWirePath =
    options.rawWirePath === true &&
    localLab &&
    options.redirectHop !== true &&
    options.requireTargetRole !== true
  const normalizedPath = `${url.pathname}${url.search}`
  const canonical = canonicalPathAndQuery(normalizedPath)
  if (
    (!allowRawWirePath && (canonical === null || hasUnsafeAdmissionPath(normalizedPath))) ||
    (allowRawWirePath &&
      (!normalizedPath.startsWith('/') ||
        normalizedPath.startsWith('//') ||
        /[\x00-\x1f\x7f]/.test(normalizedPath)))
  ) {
    return fail(
      'malformed_path',
      'path_syntax',
      'Redirect path is not canonical or contains ambiguous path syntax.',
    )
  }
  const effectiveCanonical = canonical ?? normalizedPath
  const grantedLoopback = isGrantedLoopbackOrigin(normalizedOrigin, o =>
    isOriginInGrantScope(grant, o),
  )
  const safeUrl = allowRawWirePath
    ? isSafeAdmissionUrl(
        new URL('/', url.origin),
        options.allowQuery ?? true,
        localLab,
        grantedLoopback,
        grant.allowedPorts,
        core.options.env,
      ) &&
      !url.username &&
      !url.password &&
      !url.hash &&
      !url.pathname.startsWith('//')
    : isSafeAdmissionUrl(
        url,
        options.allowQuery ?? true,
        localLab,
        grantedLoopback,
        grant.allowedPorts,
        core.options.env,
      )
  if (!safeUrl) {
    return fail(
      'out_of_scope',
      'grant_scope',
      'Destination is outside the current assignment scope.',
    )
  }
  if (checkExplicitDenylist(core.options, normalizedOrigin, effectiveCanonical)) {
    return fail(
      'explicit_denylist',
      'explicit_denylist',
      'Redirect destination matches an explicit denylist.',
    )
  }

  if (options.redirectHop && localLab && !isLocalLabRedirectTargetOrigin(normalizedOrigin)) {
    return fail(
      'local_lab_redirect_escape',
      'local_lab_containment',
      'Local-lab requests may not follow redirects outside the isolated lab network.',
    )
  }
  const effectiveScopePolicy = effectiveScopePolicyFor(grant, resolveGrantApprovalContext(grant))
  if (
    options.requireTargetRole &&
    effectiveScopePolicy &&
    originRoleFor(effectiveScopePolicy, normalizedOrigin) !== 'target'
  ) {
    return fail(
      'origin_role_restricted',
      'scope_policy:target_role_only',
      'Passive root discovery is only permitted for target origins.',
    )
  }
  if (effectiveScopePolicy) {
    const scopeDecision = evaluateScopeRequest(effectiveScopePolicy, {
      origin: normalizedOrigin,
      method: 'GET',
      pathAndQuery: effectiveCanonical,
      ...(options.redirectHop !== undefined ? { redirectHop: options.redirectHop } : {}),
      surface: 'broker',
    })
    if (!scopeDecision.allowed) {
      return fail(
        scopeDenialReasonCode(scopeDecision.code),
        `scope_policy:${scopeDecision.code}`,
        scopeDecision.reason,
      )
    }
    if (
      (!allowRawWirePath || Boolean(effectiveScopePolicy.routeDenylist?.length)) &&
      isRouteDenylisted(effectiveScopePolicy, effectiveCanonical)
    ) {
      return fail(
        'staging_denylist',
        'scope_policy:staging_denylist',
        'Redirect destination is on the staging denylist.',
      )
    }
  }
  if (!isOriginInGrantScope(grant, normalizedOrigin, effectiveScopePolicy)) {
    return fail(
      'out_of_scope',
      'grant_scope',
      'Destination is outside the current assignment scope.',
    )
  }
  if (core.options.scopeHopValidator) {
    const validated = core.options.scopeHopValidator(url, options.redirectHop === true)
    if (!validated.allowed) return validated
  }
  if (core.host.hasDestructiveContent(effectiveCanonical)) {
    return fail(
      'destructive_payload',
      'denylist:destructive_payload',
      'Redirect destination is blocked by Kovo destructive-payload denylist.',
    )
  }
  return {
    outcome: 'allow',
    allowed: true,
    reason: 'Redirect hop is inside the approved scope.',
    reasonCode: 'allowed',
    matchedRule: 'grant_scope',
    effectiveTier,
    capabilityTier,
    normalizedMethod: 'GET',
    normalizedOrigin,
    normalizedPath,
    localLab,
    parsedUrl: url,
    normalizedHeaders: {},
  }
}

/**
 * H-4 Per-target Batch / Race Burst Admission:
 *   1. Enforces Tier >= 2 (`supervised` / `autonomous`) and 2..10 batch bounds.
 *   2. Phase 1 (non-consuming): runs all static scope/denylist/tier/header/destructive checks
 *      across EVERY item first so a bad sibling never burns an earlier item's single-use grant.
 *   3. Phase 2 (consuming): evaluates EVERY target individually against leases & exact approval
 *      grants — approval of item 0 NEVER authorizes a distinct item 1.
 */
export function admitBatch(
  core: AdmissionEngineCore,
  admit: AdmitFn,
  requests: readonly AdmissionRequest[],
  grantArg?: AdmissionGrant,
  options: BatchAdmitOptions = {},
): BatchAdmissionDecision {
  const grant = grantArg ?? (requests[0] ? core.options.grantLookup?.(requests[0]) : undefined)
  const capabilityTier = admissionTierToCapabilityTier(grant?.tier)
  const effectiveTier = capabilityTierToAdmissionTier(capabilityTier)
  const isRace = options.isRaceBurst === true
  const minSize = options.minSize ?? 2
  const maxSize = options.maxSize ?? 10

  if (!grant) {
    return {
      outcome: 'deny',
      allowed: false,
      reason: 'No admission grant is configured for this batch.',
      reasonCode: 'missing_grant',
      matchedRule: 'grant_required',
      effectiveTier,
      capabilityTier,
      decisions: [],
      failedIndex: null,
    }
  }
  if (capabilityTier < 2) {
    return {
      outcome: 'deny',
      allowed: false,
      reason: isRace
        ? 'Safe race-condition burst execution (executeRaceBurst) requires Tier 2 or Tier 3.'
        : 'Synchronized parallel batches (executeBatch) require Tier 2 or Tier 3.',
      reasonCode: 'tier_insufficient',
      matchedRule: 'tier:batch_requires_supervised',
      effectiveTier,
      capabilityTier,
      decisions: [],
      failedIndex: null,
    }
  }
  if (!Array.isArray(requests) || requests.length < minSize || requests.length > maxSize) {
    return {
      outcome: 'deny',
      allowed: false,
      reason: isRace
        ? `executeRaceBurst requires between ${minSize} and ${maxSize} requests.`
        : `executeBatch requires between ${minSize} and ${maxSize} requests.`,
      reasonCode: 'batch_size_invalid',
      matchedRule: 'batch:size_bounds',
      effectiveTier,
      capabilityTier,
      decisions: [],
      failedIndex: null,
    }
  }

  // Phase 1: static non-consuming pre-flight across ALL items in the batch.
  for (let i = 0; i < requests.length; i += 1) {
    const pre = admit({ ...requests[i]!, isRaceBurst: isRace }, grant, {
      evaluateConsumingHooks: false,
    })
    if (!pre.allowed) {
      return {
        outcome: pre.outcome,
        allowed: false,
        reason: pre.reason,
        reasonCode: pre.reasonCode,
        matchedRule: pre.matchedRule,
        effectiveTier: pre.effectiveTier,
        capabilityTier: pre.capabilityTier,
        decisions: [pre],
        failedIndex: i,
      }
    }
  }

  // Phase 2: per-target consuming evaluation (H-4: every target evaluated individually).
  const decisions: AdmissionDecision[] = []
  for (let i = 0; i < requests.length; i += 1) {
    const dec = admit({ ...requests[i]!, isRaceBurst: isRace }, grant, {
      evaluateConsumingHooks: true,
      budgetWeight: 1,
    })
    decisions.push(dec)
    if (!dec.allowed) {
      return {
        outcome: dec.outcome,
        allowed: false,
        reason: dec.reason,
        reasonCode: dec.reasonCode,
        matchedRule: dec.matchedRule,
        effectiveTier: dec.effectiveTier,
        capabilityTier: dec.capabilityTier,
        decisions,
        failedIndex: i,
      }
    }
  }

  return {
    outcome: 'allow',
    allowed: true,
    reason: `All ${decisions.length} batch targets admitted.`,
    reasonCode: 'allowed',
    matchedRule: isRace ? 'batch:race_admitted' : 'batch:admitted',
    effectiveTier,
    capabilityTier,
    decisions,
    failedIndex: null,
  }
}

export function evaluateBudgetAndRateHooks(
  options: RequestAdmissionEngineOptions,
  request: AdmissionRequest,
  grant: AdmissionGrant,
  normalizedOrigin: string,
  normalizedMethod: string,
  pathAndQuery: string,
  effectiveTier: AdmissionTier,
  capabilityTier: CapabilityTier,
  kind: AdmissionRequestKind,
  weight: number,
): AdmissionDecision | null {
  const budgetCtx: AdmissionBudgetContext = {
    origin: normalizedOrigin,
    method: normalizedMethod,
    pathAndQuery,
    effectiveTier,
    capabilityTier,
    kind,
    weight,
    ...(request.runId ? { runId: request.runId } : {}),
    ...(request.assignmentId ? { assignmentId: request.assignmentId } : {}),
  }
  if (options.budgetCheck) {
    const res = options.budgetCheck(budgetCtx)
    if (!res.allowed) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: res.reason,
        reasonCode: res.reasonCode ?? 'budget_exhausted',
        matchedRule: 'hook:budget',
        effectiveTier,
        capabilityTier,
        normalizedMethod,
        normalizedOrigin,
        normalizedPath: pathAndQuery,
        ...(res.retryAfterMs !== undefined ? { retryAfterMs: res.retryAfterMs } : {}),
      }
    }
  }
  if (options.rateLimitCheck) {
    const maxRps = grant.getMaxRpsPerOrigin ? grant.getMaxRpsPerOrigin() : grant.maxRpsPerOrigin
    const res = options.rateLimitCheck({
      ...budgetCtx,
      ...(maxRps !== undefined ? { maxRpsPerOrigin: maxRps } : {}),
    })
    if (!res.allowed) {
      return {
        outcome: 'deny',
        allowed: false,
        reason: res.reason,
        reasonCode: res.reasonCode ?? 'rate_limited',
        matchedRule: 'hook:rate_limit',
        effectiveTier,
        capabilityTier,
        normalizedMethod,
        normalizedOrigin,
        normalizedPath: pathAndQuery,
        ...(res.retryAfterMs !== undefined ? { retryAfterMs: res.retryAfterMs } : {}),
      }
    }
  }
  return null
}
