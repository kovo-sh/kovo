/**
 * Read-only privileged-route guard, auth token-exchange detection, route denylist and tenant-tag isolation proof.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */
import { canonicalPathAndQuery, routePatternForPath } from './policy-origins.ts'
import type { RoutePattern, ScopePolicy, ScopeRequest } from './policy-origins.ts'
import { headerValue } from './policy-text-scan.ts'
import { detectMethodOverride, isReadOnlyHttpMethod } from './policy-method-override.ts'
import { hasDestructiveActionToken } from '../../../domain/approval.ts'
import { hasSessionEndToken } from '../http/session-end-token.ts'

/** Host-injected tracing/tagging headers that must NEVER serve as standalone isolation proof. */
const HOST_INJECTED_TENANT_HEADERS: Readonly<Record<string, true>> = {
  'x-kovo-tenant-tag': true,
  'x-kovo-run-id': true,
}

/**
 * Inert static-asset suffixes: a stylesheet, source map, image or font is never an action's rendered format. Script
 * suffixes (`.js`, `.mjs`) are excluded: optional format segments (`/keys/regenerate(.:format)`) route them to the
 * action itself.
 */
const INERT_ASSET_PATH_RE = /\.(?:css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf)$/i
export type ReadOnlyPrivilegedReason = 'privileged_mutation' | 'privileged_side_effect_get'

/**
 * True when a path/query names a session- or state-destroying action (`/logout`, `?action=delete`, `revokeToken`,
 * `/api/keys/regenerate`, glued `deleteuser`): destructive verbs are judged ONLY by the shared domain predicate.
 */
function hasPrivilegedSideEffectToken(pathAndQuery: string): boolean {
  let decoded = pathAndQuery
  try {
    decoded = decodeURIComponent(pathAndQuery)
  } catch {
    /* malformed percent-encoding: judge the raw spelling */
  }
  // A session end kills the persona jar whatever suffix the route carries (`/logout.css`, `/logout;x.css`).
  if (hasSessionEndToken(decoded)) return true
  if (INERT_ASSET_PATH_RE.test(decoded.split(/[?#]/, 1)[0]!)) return false
  return hasDestructiveActionToken(decoded)
}

/**
 * `readOnlyPrivileged` guard for persona-backed (privileged) read-only exploration: permits idempotent reads
 * (safe methods, or a body operation the Operation IR decoded as read-only) and denies + records mutations,
 * method-override carriers, and side-effecting GETs that would destroy the session or state.
 */
export function evaluateReadOnlyPrivilegedGuard(input: {
  method: string
  pathAndQuery: string
  body?: string | null
  headers?: Record<string, string>
  readOperation: boolean
}): { readonly allowed: boolean; readonly reason: ReadOnlyPrivilegedReason | null } {
  const override = detectMethodOverride({
    method: input.method,
    pathAndQuery: input.pathAndQuery,
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    ...(input.body !== undefined ? { body: input.body } : {}),
  })
  if (
    override.hasOverrideRisk ||
    (!isReadOnlyHttpMethod(override.effectiveMethod, input.body) && !input.readOperation)
  ) {
    return { allowed: false, reason: 'privileged_mutation' }
  }
  if (hasPrivilegedSideEffectToken(input.pathAndQuery))
    return { allowed: false, reason: 'privileged_side_effect_get' }
  return { allowed: true, reason: null }
}

// The token / discovery segment must be TERMINAL (one optional trailing slash): `/oauth/token/revoke` and
// `/api/token/delete` are active state changes on the IdP, not a token exchange.
const authTokenPath =
  /(?:^|\/)(?:oauth2?\/token|token|connect\/token|auth\/token|\.well-known\/openid-configuration)\/?(?:$|\?)/i

/** Narrow auth-origin allowance: OIDC/OAuth token exchange (form POST) and discovery GET. */
export function isAuthTokenExchangeRequest(
  pathAndQuery: string,
  method: string,
  headers?: Record<string, string | string[] | undefined>,
): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null || !authTokenPath.test(canonical)) return false
  const upper = method.toUpperCase()
  if (upper === 'GET' || upper === 'HEAD') return true
  if (upper !== 'POST') return false
  const contentType = headerValue(headers, 'content-type').toLowerCase()
  return (
    contentType.includes('application/x-www-form-urlencoded') ||
    contentType.includes('application/json')
  )
}

export function isRouteDenylisted(policy: ScopePolicy, pathAndQuery: string): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  // Ambiguous paths never inherit a safe route's denylist classification.
  if (canonical === null) return true
  const entries = policy.routeDenylist ?? []
  if (!entries.length) return false
  const requestPath: RoutePattern = routePatternForPath(canonical)
  if (!requestPath) return true
  for (const entry of entries) {
    const raw = (entry ?? '').trim()
    if (!raw) continue
    const pattern: RoutePattern = routePatternForPath(raw.replace(/\*+$/, '') || '/')
    if (!pattern) continue
    const base = pattern !== '/' && pattern.endsWith('/') ? pattern.slice(0, -1) : pattern
    if (requestPath === base) return true
    if (base !== '/' && requestPath.startsWith(`${base}/`)) return true
    if (base === '/') return true
  }
  return false
}

/**
 * Does the request carry the run-scoped synthetic tenant tag (path, body, or headers)?
 *
 * R2-H-1 / R3-H-1(a): When `ignoreHostInjected` is true (always enforced on derived `staging_isolated` runs), every
 * carrier the host itself may stamp is excluded so a host-stamped tag can never serve as standalone isolation proof:
 * the host tagging headers (`x-kovo-tenant-tag`, `x-kovo-run-id`) AND the whole request body (`tagStagingEntityBody`
 * / `tagStagingEntityForm` / `stagingProbeTag` may tag any body field, so no body field is structurally attributable to
 * the target). Only the path and non-host headers remain admissible.
 */
export function requestCarriesTenantTag(
  request: ScopeRequest,
  tenantTag: string | null | undefined,
  options: { ignoreHostInjected?: boolean } = {},
): boolean {
  const tag = (tenantTag ?? '').trim().toLowerCase()
  if (!tag) return false
  const ignoreHostInjected = options.ignoreHostInjected === true
  const haystack = [
    request.pathAndQuery,
    ignoreHostInjected ? '' : (request.body ?? ''),
    ...Object.entries(request.headers ?? {})
      .filter(
        ([key]) =>
          !ignoreHostInjected || !Object.hasOwn(HOST_INJECTED_TENANT_HEADERS, key.toLowerCase()),
      )
      .flatMap(([key, value]) => [key, Array.isArray(value) ? value.join(' ') : (value ?? '')]),
  ]
    .join('\n')
    .toLowerCase()
  return haystack.includes(tag)
}
