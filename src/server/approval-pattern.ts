/**
 * Canonicalizes and matches operator-approved endpoint path patterns through the shared scope
 * path primitive, keeping admission, leases, denylists, and approvals on one interpretation.
 */
import { createHash } from 'node:crypto'
import {
  deriveOperatorPrefixPatternFromNormalized,
  evaluateClientApprovalLeaseEligibility,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  isConcreteApprovalIdSegment,
  hasDestructiveActionToken,
  isHighRiskOrExternalMutationPath,
  isHostNonDestructiveLease,
  isNonDestructiveMutationMethod,
  isPrefixApprovalPattern,
  NON_DESTRUCTIVE_MUTATION_METHODS,
} from '../domain/approval.ts'
import type {
  ApprovalLeaseScope,
  ApprovalPathPatternSource,
  ApprovedEndpointPattern,
} from '../domain/approval.ts'
import { canonicalPathAndQuery, detectMethodOverride } from './core/scope/policy.ts'
import { LEASE_BODY_SCAN_MAX_CHARS } from './core/scope/lease-body-walk.ts'
import {
  classifyLeaseMutationCarriers,
  detectLeaseMultipartKind,
  evaluateLeaseCarrierEligibility,
  leaseCarrierRefusal,
  leaseHeaderLookup,
} from './approval-lease-carriers.ts'
import type {
  LeaseEligibilityCode,
  LeaseEligibilityInput,
  LeaseEligibilityResult,
  LeaseEligibilityScope,
  LeaseMatchContext,
} from './approval-lease-carriers.ts'

export {
  evaluateLeaseCarrierEligibility,
  hasDestructiveActionToken,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  isHighRiskOrExternalMutationPath,
  isHostNonDestructiveLease,
  isNonDestructiveMutationMethod,
  isPrefixApprovalPattern,
  NON_DESTRUCTIVE_MUTATION_METHODS,
}
export type {
  ApprovalPathPatternSource,
  LeaseEligibilityCode,
  LeaseEligibilityInput,
  LeaseEligibilityResult,
  LeaseEligibilityScope,
  LeaseMatchContext,
}

const PLACEHOLDER_SEGMENT = /^(?::[A-Za-z0-9_]+|\{[A-Za-z0-9_]+\}|\[[A-Za-z0-9_]+\])$/

/**
 * True only for genuinely identifier-shaped path segments (numeric, UUID, Mongo id, long hex,
 * prefixed id, or a high-entropy opaque token). A wildcard in an approved endpoint pattern must
 * never match a sibling verb or a literal path word: that is how an approval for
 * `POST /api/items/<id>` used to cover `POST /api/items/delete`.
 */
function isConcreteIdSegment(segment: string): boolean {
  return isConcreteApprovalIdSegment(segment)
}

function isIdLikeSegment(segment: string): boolean {
  return PLACEHOLDER_SEGMENT.test(segment) || isConcreteIdSegment(segment)
}

export interface NormalizeApprovalPathOptions {
  /**
   * Provenance of the input path (SECURITY-REAUDIT 1.3 / R3-H-9 / R4-H-1):
   * - `'card_path'` (default): worker-originated path from an approval card or target request.
   *   Literal `*` and `**` segments are escaped to `%2a` / `%2a%2a` so they match ONLY the exact
   *   literal path segment and never produce a wildcard or prefix glob. Concrete ID segments
   *   (numeric, UUID, Mongo ID, etc.) still generalize to `*`.
   * - `'operator_explicit'`: pattern explicitly authored by a human operator. Preserves `*`
   *   (single ID-shaped segment wildcard), `:id`/`{id}`/`[id]` placeholders, and trailing `**`
   *   (prefix wildcard, requiring at least two fixed non-wildcard prefix segments).
   */
  source?: ApprovalPathPatternSource
}

export interface ApprovalPathGlobInspection {
  /** True when any pathname segment contains a `*` glob metacharacter. */
  hasGlobMetacharacters: boolean
  /** True when any pathname segment is an exact `*` or `**` wildcard segment. */
  hasWildcardSegment: boolean
  /** True when any pathname segment is the `**` prefix-glob segment. */
  hasPrefixGlobSegment: boolean
  /** Offending pathname segments containing `*`, in path order. */
  globSegments: string[]
}

const ORIGIN_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i

/**
 * Inspect a worker-submitted request `pathAndQuery` for glob metacharacters (`*`, `**`) in its
 * pathname segments so approval cards can be flagged before operator review (R3-H-9).
 * Query strings and fragments are excluded because approval patterns operate on pathnames only.
 */
export function inspectApprovalPathGlobs(pathAndQuery: string): ApprovalPathGlobInspection {
  const canonical = canonicalPathAndQuery(pathAndQuery)
  let pathname: string
  if (canonical !== null) {
    pathname = canonical.split('?', 1)[0]!
  } else {
    const trimmed = (pathAndQuery || '').trim()
    const withoutOrigin = ORIGIN_PREFIX_RE.test(trimmed) ? trimmed.replace(ORIGIN_PREFIX_RE, '') : trimmed
    const q = withoutOrigin.indexOf('?')
    const h = withoutOrigin.indexOf('#')
    const cut = q >= 0 && h >= 0 ? Math.min(q, h) : q >= 0 ? q : h
    pathname = cut >= 0 ? withoutOrigin.slice(0, cut) : withoutOrigin
  }

  const globSegments: string[] = []
  let hasWildcardSegment = false
  let hasPrefixGlobSegment = false
  for (const seg of pathname.split('/')) {
    if (!seg) continue
    if (seg.includes('*')) {
      globSegments.push(seg)
      if (seg === '*' || seg === '**') hasWildcardSegment = true
      if (seg === '**') hasPrefixGlobSegment = true
    }
  }
  return {
    hasGlobMetacharacters: globSegments.length > 0,
    hasWildcardSegment,
    hasPrefixGlobSegment,
    globSegments,
  }
}

export function hasApprovalPathGlobMetacharacters(pathAndQuery: string): boolean {
  return inspectApprovalPathGlobs(pathAndQuery).hasGlobMetacharacters
}

export function normalizeOriginKey(origin: string): string {
  try {
    return new URL(origin).origin.toLowerCase()
  } catch {
    return origin.trim().toLowerCase().replace(/\/+$/, '')
  }
}

/**
 * Canonicalize request headers into a deterministically ordered, lowercased record for approval
 * fingerprinting and batch target grouping (`H-4`). HTTP/2 pseudo-headers (`:authority`, `:path`,
 * ...) are transport-volatile (stripped by admission, already bound via origin/method/path) and excluded.
 */
export function canonicalizeApprovalHeaders(
  headers?: Record<string, string | string[] | undefined>,
): Record<string, string> {
  if (!headers) return {}
  const entries: Array<[string, string]> = []
  for (const [rawKey, rawValue] of Object.entries(headers)) {
    if (rawValue === undefined) continue
    const key = rawKey.trim().toLowerCase()
    if (!key || key.startsWith(':')) continue
    const value = Array.isArray(rawValue)
      ? rawValue.map(v => v.trim()).join(', ')
      : String(rawValue).trim()
    entries.push([key, value])
  }
  entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  const out = new Map<string, string>()
  for (const [k, v] of entries) {
    const prior = out.get(k)
    out.set(k, prior === undefined ? v : `${prior}, ${v}`)
  }
  return Object.fromEntries(out)
}

/**
 * Stable SHA-256 digest of canonicalized request headers (`H-4`). Returns `null` when no headers
 * are present so headerless requests have a distinct, explicit digest state.
 */
export function computeApprovalHeadersDigest(
  headers?: Record<string, string | string[] | undefined>,
): string | null {
  const canonical = canonicalizeApprovalHeaders(headers)
  const keys = Object.keys(canonical)
  if (keys.length === 0) return null
  const pairs = keys.map(k => [k, canonical[k]])
  return `hdr:${createHash('sha256').update(JSON.stringify(pairs), 'utf8').digest('hex')}`
}

export function normalizeApprovalPathPattern(
  pathAndQuery: string,
  options?: NormalizeApprovalPathOptions,
): string {
  const source: ApprovalPathPatternSource = options?.source ?? 'card_path'
  const canonical = canonicalPathAndQuery(pathAndQuery)
  if (canonical === null) return ''
  let pathname = canonical.split('?', 1)[0]!
  pathname = pathname.replace(/\/{2,}/g, '/')
  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1)
  }

  const segments = pathname.split('/').map((seg, idx) => {
    if (idx === 0 && seg === '') return ''
    if (!seg) return ''
    if (seg === '*' || seg === '**') {
      if (source === 'operator_explicit') return seg
      // Escape literal worker-submitted glob segments so they match only the exact literal segment
      // and never become an ID wildcard or prefix glob (R3-H-9 / SECURITY-REAUDIT 1.3).
      return seg === '**' ? '%2a%2a' : '%2a'
    }
    if (source === 'operator_explicit' ? isIdLikeSegment(seg) : isConcreteIdSegment(seg)) {
      return '*'
    }
    return seg.toLowerCase()
  })

  return segments.join('/') || '/'
}

/**
 * Derive an explicit operator-authored prefix pattern (e.g. `/api/v1/users/123` -> `/api/v1/**`,
 * `/_actions/courses/redeem` -> `/_actions/courses/**`) from a worker-submitted request path.
 *
 * R3-H-9 / R4-H-1 invariants: returns `null` whenever the card path contains ANY glob
 * metacharacter (`*`), is malformed, has fewer than two concrete fixed prefix segments
 * (rejecting bare `/**` and single-segment `/api/**`), or targets a high-risk prefix base.
 */
export function deriveOperatorPrefixPattern(pathAndQuery: string): string | null {
  if (hasApprovalPathGlobMetacharacters(pathAndQuery)) return null
  const normalized = normalizeApprovalPathPattern(pathAndQuery, { source: 'card_path' })
  if (!normalized) return null
  return deriveOperatorPrefixPatternFromNormalized(normalized, false)
}

// ---------------------------------------------------------------------------
// Single authoritative lease-eligibility predicate (R4-H-1)
//
// Evaluated at match time across ALL THREE `leaseAuthorizes` steps (`route`,
// `prefix`, `host_nondestructive`), `RequestAdmissionEngine`, Judge Stage 1B
// (`approval-judge.ts`), and (via `evaluateClientApprovalLeaseEligibility`) the
// Queue UI so enforcement and operator consent copy can never drift apart.
// ---------------------------------------------------------------------------

/**
 * Single authoritative lease-eligibility predicate (R4-H-1).
 *
 * Evaluates whether a request is eligible for durable approval lease / pattern authorization
 * under the requested scope (`'route'`, `'prefix'`, `'host_nondestructive'`, or `'any'` for
 * broker admission pre-check before delegating to `grant.approvalLeases`):
 *   1. NEVER overrides `prod_readonly` (`readonly_environment`) under any scope.
 *   2. NEVER allows non-overridable structural risks (RCE proof, race burst, method-override
 *      carriers, compressed bodies, >64 KiB bodies, unscannable bodies, malformed multipart).
 *   3. Refuses `DELETE`, structural mutations, GraphQL mutations/unverified probes, and
 *      destructive/malformed JSON-RPC payloads (with explicit Stage 1B exact-route opt-in).
 *   4. On `'prefix'`, `'host_nondestructive'`, and `'any'` (broker pre-check): enforces
 *      `isHighRiskOrExternalMutationPath`, `hostFloor !== 'high'`, `POST|PUT|PATCH` only,
 *      no worker globs, >= 2 fixed prefix segments (for `'prefix'`), no JSON-RPC mutations,
 *      and no query- or body-carried destructive/privilege fields.
 */
export function evaluateLeaseEligibility(input: LeaseEligibilityInput): LeaseEligibilityResult {
  const method = (input.method || '').trim().toUpperCase()
  const pathAndQuery = input.pathAndQuery || '/'

  // 1. NEVER allow any approval lease to override `prod_readonly` (`readonly_environment`).
  if (input.environmentMode === 'prod_readonly') {
    return {
      eligible: false,
      code: 'readonly_environment',
      reason: 'Read-only environments (prod_readonly) never permit approval lease overrides.',
    }
  }

  // 2. Universal non-overridable structural invariants (apply across ALL scopes).
  if (input.isRceProof) {
    return { eligible: false, code: 'non_overridable_structural', reason: 'RCE proofs are never eligible for approval leases.' }
  }
  if (input.isRaceBurst) {
    return { eligible: false, code: 'non_overridable_structural', reason: 'Concurrent race bursts are never eligible for approval leases.' }
  }
  const override = detectMethodOverride({
    method: method || 'POST',
    pathAndQuery,
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    body: input.body ?? null,
  })
  const effectiveMethod = (input.effectiveMethod ?? override.effectiveMethod).trim().toUpperCase()
  const contentEncoding = leaseHeaderLookup(input.headers, 'content-encoding').trim()
  const hasCompressed = Boolean(input.hasCompressedBody) || (contentEncoding !== '' && !/^identity$/i.test(contentEncoding))
  const hasOverCap =
    Boolean(input.hasOverCapBody) ||
    override.bodyExceedsScanWindow ||
    (input.body?.length ?? 0) > LEASE_BODY_SCAN_MAX_CHARS
  const scanIncomplete = Boolean(input.overrideScanIncomplete) || override.scanIncomplete
  const hasOverride = Boolean(input.hasMethodOverride) || override.hasOverride
  const hasOverrideRisk = Boolean(input.hasOverrideRisk) || hasOverride || hasOverCap || scanIncomplete || override.hasOverrideRisk || hasCompressed
  const multipartKind = input.multipartKind ?? detectLeaseMultipartKind({
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    ...(input.hasMultipart !== undefined ? { hasMultipart: input.hasMultipart } : {}),
    body: input.body ?? null,
  })
  if (hasCompressed || hasOverCap || scanIncomplete || hasOverride || hasOverrideRisk || multipartKind === 'malformed_multipart') {
    return {
      eligible: false,
      code: 'non_overridable_structural',
      reason: 'Method-override carriers, compressed/oversized/unscannable bodies, and malformed multipart uploads are never eligible for approval leases.',
    }
  }

  // 3. Structural mutations, GraphQL mutations, and destructive/malformed JSON-RPC.
  const explicitRouteStructural = input.scope === 'route' && input.allowExplicitRouteStructural === true
  const { jsonRpc, graphqlBody } = classifyLeaseMutationCarriers(input, pathAndQuery, effectiveMethod)

  if (!explicitRouteStructural) {
    if (
      input.isStructuralMutation === true ||
      method === 'DELETE' ||
      effectiveMethod === 'DELETE' ||
      multipartKind !== 'none' ||
      input.mutationKind === 'multipart_upload' ||
      input.mutationKind === 'compressed_mutation'
    ) {
      return {
        eligible: false,
        code: 'structural_mutation',
        reason: 'DELETE, multipart uploads, and structural mutations are ineligible for durable approval leases.',
      }
    }
    if (jsonRpc === 'destructive' || jsonRpc === 'malformed') {
      return {
        eligible: false,
        code: 'jsonrpc_mutation',
        reason: 'Destructive or malformed JSON-RPC payloads are ineligible for durable approval leases.',
      }
    }
    if (graphqlBody === 'mutation') {
      return {
        eligible: false,
        code: 'graphql_mutation',
        reason: 'GraphQL mutations and unverified GraphQL requests are ineligible for durable approval leases.',
      }
    }
    // Broad scopes refuse strict-JSON rejections in the body scan below (`body_unscannable`); a route
    // lease has no body scan, so an envelope that may hide a GraphQL operation is refused here.
    if (graphqlBody === 'ambiguous' && input.scope === 'route') {
      return {
        eligible: false,
        code: 'graphql_mutation',
        reason: 'Strict-JSON-rejected bodies may hide a GraphQL mutation and are ineligible for durable approval leases.',
      }
    }
  }

  if (input.scope === 'route') {
    return { eligible: true }
  }

  // 4. Broad scopes (`prefix`, `host_nondestructive`) and broker admission pre-check (`any`).
  const clientScope: ApprovalLeaseScope = input.scope === 'any' ? 'host_nondestructive' : input.scope
  const clientCheck = evaluateClientApprovalLeaseEligibility({
    scope: clientScope,
    method: effectiveMethod,
    pathAndQuery,
    ...(input.riskLevel !== undefined ? { riskLevel: input.riskLevel } : {}),
    ...(input.environmentMode !== undefined ? { environmentMode: input.environmentMode } : {}),
    ...(input.scope === 'prefix' && input.routePattern !== undefined ? { routePattern: input.routePattern } : {}),
  })
  if (!clientCheck.eligible) {
    const code: LeaseEligibilityCode =
      !isNonDestructiveMutationMethod(effectiveMethod) ? 'method_not_allowed'
      : hasApprovalPathGlobMetacharacters(pathAndQuery) ? 'worker_glob'
      : input.riskLevel === 'high' ? 'high_risk_floor'
      : isHighRiskOrExternalMutationPath(pathAndQuery) ? 'high_risk_path'
      : 'invalid_prefix_pattern'
    return { eligible: false, code, ...(clientCheck.reason !== undefined ? { reason: clientCheck.reason } : {}) }
  }
  if (input.hostFloor === 'high') {
    return {
      eligible: false,
      code: 'high_risk_floor',
      reason: 'High-risk requests must be evaluated by the Safety Judge / human operator and cannot use a lease.',
    }
  }
  return leaseCarrierRefusal(jsonRpc, graphqlBody, pathAndQuery, input) ?? { eligible: true }
}

/**
 * Normalized segment view used for pattern matching. `wildcard` is true only for `*` and for
 * segments that are genuinely identifier-shaped; literals must match exactly (case-insensitively).
 * `**` is reserved for an explicit operator-approved prefix pattern and is only honoured as the
 * final segment with at least two fixed non-wildcard prefix segments (R4-H-1).
 */
interface ApprovalPathSegment {
  value: string
  wildcard: boolean
}

function parseApprovalPathSegments(
  pathAndQuery: string,
  source: ApprovalPathPatternSource,
): ApprovalPathSegment[] {
  const normalized = normalizeApprovalPathPattern(pathAndQuery, { source })
  if (!normalized) return []
  return normalized
    .split('/')
    .filter(Boolean)
    .map(segment => {
      if (segment === '**') return { value: '**', wildcard: false }
      if (segment === '*') return { value: '*', wildcard: true }
      return { value: segment, wildcard: false }
    })
}

/**
 * Parse a stored `ApprovedEndpointPattern.pathPattern` using its provenance `source` (defaulting
 * missing/legacy `source` to `'card_path'`, NEVER `'operator_explicit'`).
 *
 * - In `'card_path'` mode: `**` is NEVER honoured as a prefix glob (escaped to `%2a%2a`),
 *   template placeholders (`:id`, `{id}`) stay literal, and already-normalized single-segment
 *   ID wildcards (`*`, emitted when normalizing `/api/orders/123` -> `/api/orders/*`) remain
 *   ID-only wildcards (matching concrete ID segments only, never sibling verbs or literal `*`).
 * - In `'operator_explicit'` mode: preserves `*`, `:id`/`{id}`/`[id]` -> `*`, and trailing `**`.
 */
function parseStoredPatternSegments(
  pathPattern: string,
  source: ApprovalPathPatternSource,
): ApprovalPathSegment[] {
  if (source === 'operator_explicit') {
    return parseApprovalPathSegments(pathPattern, 'operator_explicit')
  }
  const canonical = canonicalPathAndQuery(pathPattern)
  if (canonical === null) return []
  let pathname = canonical.split('?', 1)[0]!
  pathname = pathname.replace(/\/{2,}/g, '/')
  if (pathname.length > 1 && pathname.endsWith('/')) {
    pathname = pathname.slice(0, -1)
  }
  return pathname
    .split('/')
    .filter(Boolean)
    .map(seg => {
      if (seg === '**') return { value: '%2a%2a', wildcard: false }
      if (seg === '*') return { value: '*', wildcard: true }
      if (isConcreteIdSegment(seg)) return { value: '*', wildcard: true }
      return { value: seg.toLowerCase(), wildcard: false }
    })
}

export function matchesApprovedEndpointPattern(
  target: { origin: string; method: string; pathAndQuery: string },
  patterns: readonly (ApprovedEndpointPattern & { source?: ApprovalPathPatternSource })[] | undefined,
  matchContext?: LeaseMatchContext,
): ApprovedEndpointPattern | undefined {
  if (!patterns?.length) return undefined
  const targetOrigin = normalizeOriginKey(target.origin)
  const targetMethod = target.method.toUpperCase()
  const targetNormalized = normalizeApprovalPathPattern(target.pathAndQuery, { source: 'card_path' })
  if (!targetNormalized) return undefined
  const targetSegs = parseApprovalPathSegments(target.pathAndQuery, 'card_path')

  for (const pattern of patterns) {
    if (normalizeOriginKey(pattern.origin) !== targetOrigin) continue
    if (pattern.method.toUpperCase() !== targetMethod) continue
    // R4-H-1: Missing/legacy `source` defaults to `'card_path'` — NEVER `'operator_explicit'`.
    const patternSource: ApprovalPathPatternSource = pattern.source ?? 'card_path'
    const patSegs = parseStoredPatternSegments(pattern.pathPattern, patternSource)
    if (patSegs.length === 0) continue

    const prefixWildcard = patternSource === 'operator_explicit' && patSegs[patSegs.length - 1]!.value === '**'
    // `**` is an explicit operator-approved prefix pattern. It is only valid as the last segment,
    // only when explicitly operator-authored (`source: 'operator_explicit'`), and must carry at
    // least TWO fixed non-wildcard prefix segments (`fixedLength >= 2`).
    if (patSegs.some((seg, i) => seg.value === '**' && i !== patSegs.length - 1)) continue
    const fixedLength = prefixWildcard ? patSegs.length - 1 : patSegs.length
    if (prefixWildcard) {
      if (fixedLength < 2) continue
      if (patSegs.slice(0, fixedLength).some(seg => seg.wildcard)) continue
    }
    if (prefixWildcard ? targetSegs.length < fixedLength : targetSegs.length !== fixedLength) continue

    let matched = true
    for (let i = 0; i < fixedLength; i += 1) {
      const pat = patSegs[i]!
      const seg = targetSegs[i]!
      if (pat.wildcard) {
        // Wildcards (explicit `*`, `:id`, `{id}`, or an ID-like literal normalized to `*`) only
        // cover genuinely identifier-shaped targets. They never cover a sibling verb.
        if (!seg.wildcard) {
          matched = false
          break
        }
      } else if (pat.value !== seg.value) {
        matched = false
        break
      }
    }
    if (!matched) continue

    // R4-H-1: Evaluate the single authoritative lease-eligibility predicate at match time on
    // prefix patterns so high-risk paths, DELETE, GraphQL/JSON-RPC, body-destructive mutations,
    // and prod_readonly are refused even for direct callers of matchesApprovedEndpointPattern.
    if (prefixWildcard) {
      const elig = evaluateLeaseEligibility({
        ...matchContext,
        scope: 'prefix',
        origin: target.origin,
        method: targetMethod,
        pathAndQuery: target.pathAndQuery,
        routePattern: pattern.pathPattern,
      })
      if (!elig.eligible) continue
    }
    return pattern
  }
  return undefined
}
