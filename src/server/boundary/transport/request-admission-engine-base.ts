/**
 * Origin scope-hop admission and budget hooks of `RequestAdmissionEngine` (`request-admission.ts`).
 * Plain functions over {@link AdmissionEngineCore}: the engine class is the only owner of state.
 */
import { type CanonicalOrigin, toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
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
  GrantApprovalContext,
  RequestAdmissionEngineOptions,
} from './request-admission-types.ts'
import { EXPLICIT_DENYLIST_PATH_RULE } from './request-admission-types.ts'
import type { AdmissionGrant } from './request-admission.ts'
import type { AdmitInternalOptions, RequestAdmitHost } from './request-admission-admit-stages.ts'
import { scopeDenialReasonCode } from './request-admission-admit-stages.ts'
import { isLocalLabRedirectTargetOrigin } from './approval-judge-stages.ts'

/** The engine's whole state: its options plus the facade-pinned screening primitives. */
export interface AdmissionEngineCore {
  readonly options: RequestAdmissionEngineOptions
  readonly host: RequestAdmitHost
}

export interface ScopeHopOptions {
  allowQuery?: boolean
  requireTargetRole?: boolean
  redirectHop?: boolean
  rawWirePath?: boolean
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
  origin: CanonicalOrigin,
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
        matchedRule: EXPLICIT_DENYLIST_PATH_RULE,
        reason: `Route ${pathAndQuery} is explicitly denylisted.`,
      }
    }
  }
  return null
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
        // @syntactic-regex: rfc RFC 9112 §3.2 request-target — CTL octets are not legal request-target characters
        /[\x00-\x1f\x7f]/.test(normalizedPath)))
  ) {
    return fail(
      'malformed_path',
      'path_syntax',
      'Redirect path is not canonical or contains ambiguous path syntax.',
    )
  }
  const effectiveCanonical = canonical ?? normalizedPath
  const origin = toCanonicalOrigin(normalizedOrigin)
  if (origin === null) {
    return fail(
      'out_of_scope',
      'grant_scope',
      'Destination is outside the current assignment scope.',
    )
  }
  const grantedLoopback = isGrantedLoopbackOrigin(origin, o =>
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
  if (checkExplicitDenylist(core.options, origin, effectiveCanonical)) {
    return fail(
      'explicit_denylist',
      'explicit_denylist',
      'Redirect destination matches an explicit denylist.',
    )
  }

  if (options.redirectHop && localLab && !isLocalLabRedirectTargetOrigin(origin)) {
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
  if (!isOriginInGrantScope(grant, origin, effectiveScopePolicy)) {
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
