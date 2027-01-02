/**
 * Origin scope-hop admission of `RequestAdmissionEngine` (`request-admission.ts`).
 * Plain functions over {@link AdmissionEngineCore}: the engine class is the only owner of state.
 */
import { toCanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  canonicalPathAndQuery,
  evaluateScopeRequest,
  isAmbiguousPath,
  originRoleFor,
} from '../../core/scope/policy.ts'
import {
  admissionTierToCapabilityTier,
  capabilityTierToAdmissionTier,
  isGrantedLoopbackOrigin,
  isLocalLabEnabled,
  isOriginInGrantScope,
  isSafeAdmissionUrl,
} from './request-admission-scope.ts'
import type {
  AdmissionDecision,
  AdmissionReasonCode,
  RequestAdmissionEngineOptions,
} from './request-admission-types.ts'
import { targetReadings, type AdmittedRequestTarget } from './admitted-request-target.ts'
import type { AdmissionGrant } from './request-admission.ts'
import type { RequestAdmitHost } from './request-admission-admit-stages.ts'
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
  /** The hop's classified target when it is the exchange's first; a redirect target is always classified afresh. */
  target?: AdmittedRequestTarget | undefined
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

  const ambiguous =
    options.target?.kind === 'ambiguous' &&
    localLab &&
    options.redirectHop !== true &&
    options.requireTargetRole !== true
      ? options.target
      : null
  const normalizedPath = `${url.pathname}${url.search}`
  const path = canonicalPathAndQuery(normalizedPath)
  const target = ambiguous ?? (path === null ? null : ({ kind: 'canonical', path } as const))
  if (target === null) {
    return fail(
      'malformed_path',
      'path_syntax',
      'Redirect path is not canonical or contains ambiguous path syntax.',
    )
  }
  const readings = targetReadings(target)
  const origin = toCanonicalOrigin(normalizedOrigin)
  if (origin === null) {
    return fail(
      'out_of_scope',
      'grant_scope',
      'Destination is outside the current assignment scope.',
    )
  }
  const grantedLoopback = isGrantedLoopbackOrigin(origin, o => isOriginInGrantScope(grant, o))
  // An ambiguous target's path was admitted by its readings: only the rest of its URL is checked here.
  const safeUrl =
    !url.username &&
    !url.password &&
    !url.hash &&
    isSafeAdmissionUrl(
      ambiguous ? new URL('/', url.origin) : url,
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
  if (options.redirectHop && localLab && !isLocalLabRedirectTargetOrigin(origin)) {
    return fail(
      'local_lab_redirect_escape',
      'local_lab_containment',
      'Local-lab requests may not follow redirects outside the isolated lab network.',
    )
  }
  const effectiveScopePolicy = grant.scopePolicy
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
      pathAndQuery: normalizedPath,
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
    if (readings.some(isAmbiguousPath)) {
      return fail(
        'malformed_path',
        'path_syntax',
        'Redirect path is not canonical or contains ambiguous path syntax.',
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
  if (
    [normalizedPath, ...(ambiguous ? [ambiguous.raw] : []), ...readings].some(
      core.host.hasDestructiveContent,
    )
  ) {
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
