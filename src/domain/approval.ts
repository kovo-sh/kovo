/** Capability tiers, approval policies/scopes, and browser-safe approval lease eligibility primitives. */
import { z } from 'zod'

export const capabilityTiers = [0, 1, 2, 3] as const
export type CapabilityTier = (typeof capabilityTiers)[number]

export const approvalPolicies = ['auto_review', 'yolo', 'strict'] as const
export type ApprovalPolicy = (typeof approvalPolicies)[number]

export const approvalScopes = ['once', 'route', 'prefix', 'host_nondestructive'] as const
export type ApprovalScope = (typeof approvalScopes)[number]

export const approvalLeaseScopes = ['route', 'prefix', 'host_nondestructive'] as const
export type ApprovalLeaseScope = (typeof approvalLeaseScopes)[number]

export const DEFAULT_APPROVAL_LEASE_TTL_MS = 30 * 60_000
export const MIN_APPROVAL_LEASE_TTL_MS = 60_000
export const MAX_APPROVAL_LEASE_TTL_MS = 24 * 60 * 60_000
export const DEFAULT_ROUTE_LEASE_MAX_USES = 25
export const DEFAULT_PREFIX_LEASE_MAX_USES = 50
export const DEFAULT_HOST_LEASE_MAX_USES = 50
export const MAX_APPROVAL_LEASE_USES = 500

export function defaultMaxUsesForLeaseScope(scope: ApprovalLeaseScope): number {
  if (scope === 'route') return DEFAULT_ROUTE_LEASE_MAX_USES
  if (scope === 'prefix') return DEFAULT_PREFIX_LEASE_MAX_USES
  return DEFAULT_HOST_LEASE_MAX_USES
}

export interface ApprovalBlastRadiusPreview {
  scope: ApprovalScope
  origin: string
  method: string
  pattern: string
  eligible: boolean
  ineligibleReason?: string | null
  matchingRouteCount: number
  sampleRoutes: string[]
  pendingApprovalCount: number
  defaultTtlMs: number | null
  defaultMaxUses: number | null
  personaHandle: string | null
  personaBoundByDefault: boolean
}

export const NON_DESTRUCTIVE_MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH'])
export const HOST_NONDESTRUCTIVE_LEASE_METHOD = 'NON_DESTRUCTIVE'
export const HOST_NONDESTRUCTIVE_LEASE_PATTERN = 'host:non_destructive'

export function isNonDestructiveMutationMethod(method: string): boolean {
  return NON_DESTRUCTIVE_MUTATION_METHODS.has(method.trim().toUpperCase())
}

export function isHostNonDestructiveLease(lease: {
  leaseScope?: ApprovalLeaseScope | null
  method: string
  routePattern: string
}): boolean {
  if (lease.leaseScope) return lease.leaseScope === 'host_nondestructive'
  return (
    lease.method.trim().toUpperCase() === HOST_NONDESTRUCTIVE_LEASE_METHOD &&
    lease.routePattern.trim() === HOST_NONDESTRUCTIVE_LEASE_PATTERN
  )
}

export function isPrefixApprovalPattern(pathPattern: string): boolean {
  const trimmed = pathPattern.trim()
  if (!trimmed.startsWith('/') || !trimmed.endsWith('/**')) return false
  const fixedSegs = trimmed.slice(0, -3).split('/').filter(Boolean)
  if (fixedSegs.length < 2) return false
  return fixedSegs.every(
    seg => seg !== '*' && seg !== '**' && !seg.includes('*') && !seg.includes('%2a'),
  )
}

const APPROVAL_UUID_SEG = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
const APPROVAL_MONGO_ID_SEG = /^[0-9a-f]{24}$/i
const APPROVAL_NUMERIC_SEG = /^\d+$/
const APPROVAL_LONG_HEX_SEG = /^[0-9a-f]{16,}$/i
const APPROVAL_PREFIXED_ID_SEG = /^[a-z]{2,10}_[a-zA-Z0-9]{8,}$/
const APPROVAL_OPAQUE_TOKEN_SEG = /^(?=.*\d)(?=.*[a-zA-Z])[a-zA-Z0-9_-]{14,}$/
const APPROVAL_ORIGIN_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i

export function isConcreteApprovalIdSegment(segment: string): boolean {
  return (
    APPROVAL_UUID_SEG.test(segment) ||
    APPROVAL_MONGO_ID_SEG.test(segment) ||
    APPROVAL_NUMERIC_SEG.test(segment) ||
    APPROVAL_LONG_HEX_SEG.test(segment) ||
    APPROVAL_PREFIXED_ID_SEG.test(segment) ||
    APPROVAL_OPAQUE_TOKEN_SEG.test(segment)
  )
}

const HIGH_RISK_PATH_TOKENS = new Set([
  // Destructive verbs
  'delete',
  'destroy',
  'purge',
  'drop',
  'truncate',
  'wipe',
  'terminate',
  'deactivate',
  'unregister',
  'unsubscribe',
  'remove',
  'cancel',
  'close',
  'reset',
  'disable',
  'suspend',
  // Billing / financial / external payments
  'billing',
  'payment',
  'payments',
  'charge',
  'charges',
  'refund',
  'refunds',
  'payout',
  'payouts',
  'transfer',
  'transfers',
  'wire',
  'withdraw',
  'withdrawal',
  'checkout',
  'stripe',
  'invoice',
  'invoices',
  // External communications / webhooks / third-party integrations
  'email',
  'emails',
  'mail',
  'sendgrid',
  'sms',
  'webhook',
  'webhooks',
  'broadcast',
  'github',
  'gitlab',
  'bitbucket',
  'invite',
  'invites',
  'invitation',
  'invitations',
  // Privilege / credentials / admin
  'admin',
  'superadmin',
  'iam',
  'rbac',
  'role',
  'roles',
  'permission',
  'permissions',
  'privilege',
  'privileges',
  'acl',
  'acls',
  'revoke',
  'rotate',
  'reissue',
  'regenerate',
  'apikey',
  'apikeys',
  'credential',
  'credentials',
  'secret',
  'secrets',
  'oauth',
  'password',
  'passwd',
  'mfa',
  '2fa',
  'sso',
  // Uploads / code execution / deployment
  'upload',
  'uploads',
  'import',
  'exec',
  'eval',
  'shell',
  'deploy',
])

function extractRawPathname(pathAndQuery: string): string {
  const trimmed = (pathAndQuery || '').trim()
  if (!trimmed) return '/'
  const withoutOrigin = APPROVAL_ORIGIN_PREFIX_RE.test(trimmed)
    ? trimmed.replace(APPROVAL_ORIGIN_PREFIX_RE, '')
    : trimmed
  const q = withoutOrigin.indexOf('?')
  const h = withoutOrigin.indexOf('#')
  const cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h
  const raw = (cut >= 0 ? withoutOrigin.slice(0, cut) : withoutOrigin) || '/'
  return raw.startsWith('/') ? raw : `/${raw}`
}

/**
 * Browser-safe normalization mirroring `normalizeApprovalPathPattern(..., { source: 'card_path' })`:
 * collapses concrete ID segments to `*`, escapes worker `*`/`**` segments to `%2a`/`%2a%2a`, and
 * lowercases literal segments so Queue deduping and blast-radius previews match server leases 1:1.
 */
export function normalizeClientApprovalPath(pathAndQuery: string): string {
  let pathname = extractRawPathname(pathAndQuery)
  try {
    pathname = decodeURIComponent(pathname)
  } catch {
    // Keep raw pathname when percent-encoding is malformed.
  }
  pathname = pathname.replace(/\/{2,}/g, '/')
  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1)
  }
  const segments = pathname.split('/').map((seg, idx) => {
    if (idx === 0 && seg === '') return ''
    if (!seg) return ''
    if (seg === '*' || seg === '**') return seg === '**' ? '%2a%2a' : '%2a'
    if (isConcreteApprovalIdSegment(seg)) return '*'
    return seg.toLowerCase()
  })
  return segments.join('/') || '/'
}

/**
 * True when a request path targets a high-risk, destructive, financial, external-comms, admin,
 * credential, upload, or worker-glob route that a host-wide non-destructive lease MUST NEVER cover.
 */
export function isHighRiskOrExternalMutationPath(pathAndQuery: string): boolean {
  let pathname = extractRawPathname(pathAndQuery)
  try {
    pathname = decodeURIComponent(pathname)
  } catch {
    // Keep raw pathname when percent-encoding is malformed.
  }
  for (const seg of pathname.split('/')) {
    if (!seg) continue
    if (seg.includes('*')) return true
    const camelSplit = seg.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
    const tokens = camelSplit.split(/[^a-z0-9]+/).filter(Boolean)
    for (const token of tokens) {
      if (HIGH_RISK_PATH_TOKENS.has(token)) return true
    }
  }
  return false
}

/**
 * Derive a concrete operator-explicit prefix pattern (e.g. `/api/v1/**`, `/api/orders/**`,
 * `/_actions/courses/**`) from an already-normalized `card_path` pattern.
 *
 * R4-H-1 invariant: requires at least TWO fixed non-wildcard leading segments (rejecting bare `/**`
 * and single-segment `/api/**`), rejects worker glob metacharacters, and rejects high-risk prefix bases.
 */
export function deriveOperatorPrefixPatternFromNormalized(
  normalizedCardPath: string,
  hasGlobMetacharacters: boolean,
): string | null {
  if (hasGlobMetacharacters || !normalizedCardPath) return null
  const segs = normalizedCardPath.split('/').filter(Boolean)
  if (segs.length < 3) return null
  const prefixSegs: string[] = []
  for (let i = 0; i < 2; i += 1) {
    const seg = segs[i]!
    if (!seg || seg === '*' || seg === '**' || seg.includes('*') || seg.includes('%2a')) return null
    prefixSegs.push(seg)
  }
  const base = `/${prefixSegs.join('/')}`
  if (isHighRiskOrExternalMutationPath(base)) return null
  return `${base}/**`
}

/** Browser-safe operator prefix derivation for UI action buttons and blast-radius previews. */
export function deriveApprovalPrefixPattern(pathAndQuery: string): string | null {
  let pathname = extractRawPathname(pathAndQuery)
  try {
    pathname = decodeURIComponent(pathname)
  } catch {
    // Keep raw pathname when percent-encoding is malformed.
  }
  const hasGlob = pathname.split('/').some(seg => seg.includes('*'))
  if (hasGlob) return null
  return deriveOperatorPrefixPatternFromNormalized(normalizeClientApprovalPath(pathAndQuery), false)
}

/** Stable dedupe key for collapsing duplicate pending approval cards for the exact same normalized route. */
export function approvalRouteDedupeKey(ap: {
  origin: string
  method: string
  pathAndQuery: string
}): string {
  const origin = ap.origin.trim().toLowerCase().replace(/\/+$/, '')
  const method = ap.method.trim().toUpperCase()
  const route = normalizeClientApprovalPath(ap.pathAndQuery)
  return `${origin}|${method}|${route}`
}

/** Default primary approval scope for a card: `once` on `high`-risk or `DELETE`, `route` otherwise. */
export function defaultPrimaryApprovalScope(ap: {
  method?: string | null
  riskLevel?: string | null
  environmentMode?: string | null
}): 'once' | 'route' {
  if (
    ap.environmentMode === 'prod_readonly' ||
    ap.riskLevel === 'high' ||
    (ap.method ?? '').trim().toUpperCase() === 'DELETE'
  )
    return 'once'
  return 'route'
}

export interface ApprovalScopeEligibility {
  eligible: boolean
  reason?: string
  prefixPattern?: string | null
}

/**
 * Shared browser-safe lease-eligibility predicate consumed by both the Queue UI and server-side
 * `evaluateLeaseEligibility` (`src/server/approval-pattern.ts`), keeping UI buttons/copy and
 * server lease enforcement on one interpretation (R4-H-1).
 */
export function evaluateClientApprovalLeaseEligibility(input: {
  scope: ApprovalLeaseScope
  method: string
  pathAndQuery: string
  riskLevel?: string | null
  environmentMode?: string | null
  routePattern?: string | null
}): ApprovalScopeEligibility {
  const method = input.method.trim().toUpperCase()
  if (input.environmentMode === 'prod_readonly') {
    return { eligible: false, reason: 'Read-only environments never permit approval leases.' }
  }
  if (!method) return { eligible: false, reason: 'HTTP method is required.' }
  if (input.scope === 'route') {
    const route = normalizeClientApprovalPath(input.pathAndQuery)
    return route && route !== '/**'
      ? { eligible: true }
      : { eligible: false, reason: 'Route path is invalid.' }
  }
  if (!isNonDestructiveMutationMethod(method)) {
    return {
      eligible: false,
      reason:
        input.scope === 'prefix'
          ? 'Prefix leases only apply to POST, PUT, and PATCH requests (never DELETE).'
          : 'Host non-destructive leases only apply to POST, PUT, and PATCH requests.',
    }
  }
  if (input.riskLevel === 'high') {
    return {
      eligible: false,
      reason:
        input.scope === 'prefix'
          ? 'Prefix leases cannot cover high-risk requests.'
          : 'Host non-destructive leases cannot cover high-risk requests.',
    }
  }
  if (isHighRiskOrExternalMutationPath(input.pathAndQuery)) {
    return {
      eligible: false,
      reason:
        input.scope === 'prefix'
          ? 'Prefix leases exclude high-risk, external-mutation, and glob paths.'
          : 'Host non-destructive leases exclude high-risk, external-mutation, and glob paths.',
    }
  }
  if (input.scope === 'prefix') {
    const pat = input.routePattern ?? deriveApprovalPrefixPattern(input.pathAndQuery)
    if (
      !pat ||
      !isPrefixApprovalPattern(pat) ||
      isHighRiskOrExternalMutationPath(pat.slice(0, -3))
    ) {
      return {
        eligible: false,
        prefixPattern: null,
        reason: 'Prefix leases require at least two concrete non-high-risk prefix segments.',
      }
    }
    return { eligible: true, prefixPattern: pat }
  }
  return { eligible: true }
}

/** Returns the concrete prefix pattern when a card is eligible for `prefix` approval, else `null`. */
export function eligibleApprovalPrefixPattern(ap: {
  method: string
  pathAndQuery: string
  riskLevel?: string | null
  environmentMode?: string | null
}): string | null {
  const res = evaluateClientApprovalLeaseEligibility({ scope: 'prefix', ...ap })
  return res.eligible ? (res.prefixPattern ?? null) : null
}

/** True when a card is eligible for `host_nondestructive` approval (`POST`/`PUT`/`PATCH`, non-`high`, non-high-risk path). */
export function isHostNonDestructiveEligibleCard(ap: {
  method: string
  pathAndQuery: string
  riskLevel?: string | null
  environmentMode?: string | null
}): boolean {
  return evaluateClientApprovalLeaseEligibility({ scope: 'host_nondestructive', ...ap }).eligible
}

/** Shared scope copy helper driven by the same lease-eligibility semantics (`R4-H-1`). */
export function formatApprovalScopeHint(
  scope: ApprovalScope,
  opts: {
    method: string
    originHost: string
    routePattern: string
    prefixPattern?: string | null
    tail?: string | null
  },
): string {
  const m = opts.method.trim().toUpperCase()
  if (scope === 'once')
    return `Approve once: ${m} ${opts.routePattern} · single request only (no lease)`
  if (scope === 'route')
    return `Approve route: ${m} ${opts.routePattern} · ${opts.tail ?? 'reuses lease on this route'}`
  if (scope === 'prefix')
    return `Approve prefix: ${m} ${opts.prefixPattern || opts.routePattern} · ${opts.tail ?? 'non-high-risk only (no high-risk/GraphQL/JSON-RPC)'}`
  return [
    `Approve host: POST/PUT/PATCH on ${opts.originHost} (no DELETE, high-risk, GraphQL/JSON-RPC)`,
    opts.tail,
  ]
    .filter(Boolean)
    .join(' · ')
}

export type ApprovalPathPatternSource = 'card_path' | 'operator_explicit'

export interface ApprovedEndpointPattern {
  origin: string
  method: string
  pathPattern: string
  source?: ApprovalPathPatternSource
  scopeRevision?: number
  createdAt?: number
}

export const approvedEndpointPatternSchema = z.object({
  origin: z.string().trim().min(1).max(253),
  method: z.string().trim().min(1).max(16),
  pathPattern: z.string().trim().min(1).max(512),
  source: z.enum(['card_path', 'operator_explicit']).optional(),
  scopeRevision: z.number().int().nonnegative().optional(),
  createdAt: z.number().int().nonnegative().optional(),
})
