/**
 * Read-only privileged-route guard, auth token-exchange detection and route denylist.
 * Split out of `policy.ts`, which re-exports the public surface unchanged.
 */
import { canonicalPathAndQuery, routePatternForPath } from './policy-origins.ts'
import type { RoutePattern } from './policy-origins.ts'
import { headerValue } from './policy-text-scan.ts'
import { detectMethodOverride, isReadOnlyHttpMethod } from './policy-method-override.ts'
import { isReadOnlyEgressRequest } from './policy-graphql.ts'
import { decodeValidEscapes, hasDestructiveActionToken } from '../../../domain/approval.ts'
import type { AuthCustodyRoute } from '../http/auth-custody-facts.ts'
import { hitsSessionEndRoute } from '../http/session-end-wire.ts'

/**
 * Inert static-asset suffixes: a stylesheet, source map, image or font is never an action's rendered format. Script
 * suffixes (`.js`, `.mjs`) are excluded: optional format segments (`/keys/regenerate(.:format)`) route them to the
 * action itself.
 */
const INERT_ASSET_PATH_RE = /\.(?:css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf)$/i
export type ReadOnlyPrivilegedReason = 'privileged_mutation' | 'privileged_side_effect_get'

/**
 * True when a path/query names a state-destroying action (`?action=delete`, `revokeToken`, `/api/keys/regenerate`,
 * glued `deleteuser`): destructive verbs are judged ONLY by the shared domain predicate. A session end is never read
 * from a path spelling: only a wire-attested session-end route refuses (`evaluateReadOnlyPrivilegedGuard`).
 */
function hasPrivilegedSideEffectToken(pathAndQuery: string): boolean {
  const decoded = decodeValidEscapes(pathAndQuery)
  if (INERT_ASSET_PATH_RE.test(decoded.split(/[?#]/, 1)[0]!)) return false
  return hasDestructiveActionToken(decoded)
}

/**
 * `readOnlyPrivileged` guard for persona-backed (privileged) read-only exploration: permits idempotent reads
 * (safe methods whose URL carries no GraphQL write, or a body operation the Operation IR decoded as read-only) and
 * denies + records mutations,
 * method-override carriers, side-effecting GETs that would destroy state, and any request to a route the wire
 * attested to end a session (`sessionEndRoutes`: login-capture custody plus the broker's session-end tripwire).
 */
export function evaluateReadOnlyPrivilegedGuard(input: {
  method: string
  /** Request origin (`URL.origin`): session-end routes are origin-qualified. */
  origin: string
  pathAndQuery: string
  /** The run's wire-attested session-end routes (`RequestBroker.sessionEndRoutes`). */
  sessionEndRoutes: readonly AuthCustodyRoute[]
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
  const reads = isReadOnlyHttpMethod(override.effectiveMethod, input.body)
    ? isReadOnlyEgressRequest(input, override)
    : input.readOperation
  if (override.hasOverrideRisk || !reads) {
    return { allowed: false, reason: 'privileged_mutation' }
  }
  const cut = [input.pathAndQuery.indexOf('?'), input.pathAndQuery.indexOf('#')].filter(i => i >= 0)
  const path = cut.length === 0 ? input.pathAndQuery : input.pathAndQuery.slice(0, Math.min(...cut))
  const route = { origin: input.origin, method: override.effectiveMethod, path }
  if (hitsSessionEndRoute(input.sessionEndRoutes, route))
    return { allowed: false, reason: 'privileged_side_effect_get' }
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

/** A path that servers may read in more than one way: it never counts as the route it seems to name. */
export const isAmbiguousPath = (pathAndQuery: string): boolean =>
  canonicalPathAndQuery(pathAndQuery) === null

/** Whether the path is, or lies below, one of the route prefixes. An ambiguous path matches: it may be any of them. */
export function matchesRoutePrefix(prefixes: readonly string[], pathAndQuery: string): boolean {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return true
  if (!prefixes.length) return false
  const requestPath: RoutePattern = routePatternForPath(canonical)
  if (!requestPath) return true
  for (const entry of prefixes) {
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
