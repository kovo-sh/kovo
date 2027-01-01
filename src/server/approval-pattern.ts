/**
 * Which writes are non-destructive (`evaluateLeaseEligibility`), and the canonical header digest of a single-use approval.
 */
import { createHash } from 'node:crypto'
import {
  evaluateClientApprovalLeaseEligibility,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  hasDestructiveActionToken,
  isHighRiskOrExternalMutationPath,
  isNonDestructiveMutationMethod,
  isPrefixApprovalPattern,
  NON_DESTRUCTIVE_MUTATION_METHODS,
} from '../domain/approval.ts'
import type { ApprovalLeaseScope } from '../domain/approval.ts'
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
  isNonDestructiveMutationMethod,
  isPrefixApprovalPattern,
  NON_DESTRUCTIVE_MUTATION_METHODS,
}
export type {
  LeaseEligibilityCode,
  LeaseEligibilityInput,
  LeaseEligibilityResult,
  LeaseEligibilityScope,
  LeaseMatchContext,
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

// ---------------------------------------------------------------------------
// Single authoritative lease-eligibility predicate (R4-H-1)
//
// Asked by the local-lab recon guard (`approval-judge-stages.ts`): which writes of a shared explore hop destroy nothing.
// ---------------------------------------------------------------------------

/**
 * Single authoritative lease-eligibility predicate (R4-H-1).
 *
 * Evaluates whether a request is non-destructive enough for the requested scope (`'route'`, `'prefix'`,
 * `'host_nondestructive'`, or `'any'`):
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
      reason: 'High-risk requests must be decided by a human operator and cannot use a lease.',
    }
  }
  return leaseCarrierRefusal(jsonRpc, graphqlBody, pathAndQuery, input) ?? { eligible: true }
}
