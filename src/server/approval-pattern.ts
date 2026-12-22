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
  isHighRiskCarrierKey,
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
import {
  canonicalPathAndQuery,
  detectMethodOverride,
  isVerifiedReadOnlyGraphqlQuery,
} from './core/scope/policy.ts'
import { parseStrictJson } from './core/scope/policy-strict-json.ts'
import { isDocumentBoundApqExtension } from './core/scope/policy-graphql.ts'
import { parseGraphqlExecutableDocument } from './core/graphql/lexer.ts'
import type { EnvironmentMode } from './core/scope/policy.ts'
import { LEASE_BODY_SCAN_MAX_CHARS, scanLeaseBody } from './core/scope/lease-body-walk.ts'
import type { LeaseBodyScanResult } from './core/scope/lease-body-walk.ts'

export {
  hasDestructiveActionToken,
  HOST_NONDESTRUCTIVE_LEASE_METHOD,
  HOST_NONDESTRUCTIVE_LEASE_PATTERN,
  isHighRiskOrExternalMutationPath,
  isHostNonDestructiveLease,
  isNonDestructiveMutationMethod,
  isPrefixApprovalPattern,
  NON_DESTRUCTIVE_MUTATION_METHODS,
}
export type { ApprovalPathPatternSource }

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
  const out: Record<string, string> = {}
  for (const [k, v] of entries) {
    out[k] = k in out ? `${out[k]}, ${v}` : v
  }
  return out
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

const LEASE_DESTRUCTIVE_BODY_ACTION_KEYS: Readonly<Record<string, true>> = {
  action: true, op: true, operation: true, command: true, cmd: true, method: true, type: true, intent: true,
  event: true, task: true, mutation: true,
}

/**
 * One key/value visitor for every request carrier; structured keys (`order[action]`, `user.role`) judge each segment.
 * Keys go through the shared route-subject gate ({@link isHighRiskCarrierKey}), never a second key vocabulary.
 */
function leaseCarrierKeyVisitor(rawKey: string, rawVal: unknown): string | null {
  const key = rawKey.trim()
  for (const segment of new Set([key, ...key.split(/[[\].]+/).filter(Boolean)])) {
    const norm = segment.toLowerCase()
    if (isHighRiskCarrierKey(segment)) return `high-risk key "${norm}"`
    if (Object.hasOwn(LEASE_DESTRUCTIVE_BODY_ACTION_KEYS, norm) && typeof rawVal === 'string' && hasDestructiveActionToken(rawVal)) {
      return `destructive action value under "${norm}"`
    }
  }
  return null
}

/** URL query carrier: decoded as `&`- and `;`-separated pairs; undecodable or over-cap queries fail closed. */
function scanLeaseQuery(pathAndQuery: string): LeaseBodyScanResult {
  const at = pathAndQuery.indexOf('?')
  const raw = at >= 0 ? (pathAndQuery.slice(at + 1).split('#', 1)[0] ?? '') : ''
  if (raw.length > LEASE_BODY_SCAN_MAX_CHARS) {
    return { kind: 'unscannable', reason: `query exceeds LEASE_BODY_SCAN_MAX_CHARS (${LEASE_BODY_SCAN_MAX_CHARS})` }
  }
  try {
    decodeURIComponent(raw)
  } catch {
    return { kind: 'unscannable', reason: 'query has malformed percent-encoding' }
  }
  for (const [key, val] of new URLSearchParams(raw.replace(/;/g, '&'))) {
    const hit = leaseCarrierKeyVisitor(key, val)
    if (hit) return { kind: 'destructive', reason: `query ${hit}` }
  }
  return { kind: 'safe' }
}

/** Durable-lease carrier classification (R2 L01 P0-1): query then body, one visitor; only `safe` is lease-eligible. */
function scanLeaseCarriers(pathAndQuery: string, body: string | null | undefined, headers?: Record<string, string>): LeaseBodyScanResult {
  const query = scanLeaseQuery(pathAndQuery)
  if (query.kind !== 'safe') return query
  return scanLeaseBody(body, leaseHeaderLookup(headers, 'content-type'), leaseCarrierKeyVisitor)
}

export type LeaseEligibilityScope = ApprovalLeaseScope | 'any'

export interface LeaseMatchContext {
  origin?: string
  body?: string | null
  headers?: Record<string, string>
  hasMultipart?: boolean
  multipartKind?: 'none' | 'multipart' | 'malformed_multipart'
  isRaceBurst?: boolean
  isRceProof?: boolean
  hasCompressedBody?: boolean
  hasMethodOverride?: boolean
  hasOverCapBody?: boolean
  overrideScanIncomplete?: boolean
  hasOverrideRisk?: boolean
  isStructuralMutation?: boolean
  mutationKind?: string
  effectiveMethod?: string
  hostFloor?: 'low' | 'medium' | 'high'
  riskLevel?: string | null
  environmentMode?: EnvironmentMode | null
  confirmedGraphqlEndpoints?: readonly string[]
  /**
   * Set ONLY by Judge Stage 1B for exact `route` patterns explicitly approved by an operator,
   * preserving exact-route DELETE & well-formed multipart approval while keeping prefix/host strict.
   */
  allowExplicitRouteStructural?: boolean
}

export interface LeaseEligibilityInput extends LeaseMatchContext {
  scope: LeaseEligibilityScope
  method: string
  pathAndQuery: string
  routePattern?: string | null
}

export type LeaseEligibilityCode =
  | 'readonly_environment'
  | 'non_overridable_structural'
  | 'structural_mutation'
  | 'method_not_allowed'
  | 'high_risk_path'
  | 'high_risk_floor'
  | 'worker_glob'
  | 'invalid_prefix_pattern'
  | 'graphql_mutation'
  | 'jsonrpc_mutation'
  | 'body_destructive_mutation'
  | 'body_unscannable'

export interface LeaseEligibilityResult {
  eligible: boolean
  code?: LeaseEligibilityCode
  reason?: string
}

function leaseHeaderLookup(headers: Record<string, string> | undefined, name: string): string {
  if (!headers) return ''
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v
  }
  return ''
}

function detectLeaseMultipartKind(input: {
  headers?: Record<string, string>
  hasMultipart?: boolean
  body?: string | null
}): 'none' | 'multipart' | 'malformed_multipart' {
  const contentType = leaseHeaderLookup(input.headers, 'content-type').trim()
  const declared = /^multipart\//i.test(contentType)
  const head = (input.body ?? '').slice(0, LEASE_BODY_SCAN_MAX_CHARS)
  const boundaryBody =
    /(?:^|\r?\n)--[-A-Za-z0-9'()+_,./:=?]{1,70}\r?\n/i.test(head) ||
    /content-disposition:\s*form-data/i.test(head)
  if (!input.hasMultipart && !declared && !boundaryBody) return 'none'
  if (declared && !/\bboundary\s*=\s*\S+/i.test(contentType)) return 'malformed_multipart'
  return 'multipart'
}

function isGraphqlPathForLease(pathAndQuery: string): boolean {
  const pathname = (pathAndQuery.split('?')[0] ?? pathAndQuery).split('#')[0] ?? ''
  const segments = pathname.split('/').filter(Boolean)
  return segments.length > 0 && segments[segments.length - 1]!.toLowerCase() === 'graphql'
}

/**
 * True when one GraphQL document can run a non-`query` operation under the single spec parser
 * (`core/graphql/lexer.ts`): comments, directives, fragments, and multi-op documents read exactly as a
 * spec server reads them. A budget-truncated parse fails closed; a non-executable document cannot run.
 */
function graphqlDocumentMayMutate(document: string): boolean {
  const parsed = parseGraphqlExecutableDocument(document, null)
  return parsed.ok ? parsed.operations.some(op => op.type !== 'query') : parsed.truncated
}

/**
 * One GraphQL-over-HTTP envelope (object root, batch element, or URL/form params). A persisted query
 * (`extensions.persistedQuery`) can resolve server-side to any operation, so it fails closed unless its
 * hash is bound to the inline document the server then executes.
 */
function graphqlEnvelopeMayMutate(item: unknown): boolean {
  if (!item || typeof item !== 'object' || Array.isArray(item)) return false
  const { query, extensions } = item as Record<string, unknown>
  const ext = typeof extensions === 'string' ? parseStrictJson(extensions) : extensions
  // A string the strict validator rejects (duplicate/escaped key, malformed) may still hide a persisted query.
  if (typeof extensions === 'string' && extensions.trim() !== '' && ext === undefined) return true
  const persisted =
    ext !== null && typeof ext === 'object' && !Array.isArray(ext) && Object.prototype.hasOwnProperty.call(ext, 'persistedQuery')
  if (typeof query !== 'string') return persisted
  if (persisted && !isDocumentBoundApqExtension(ext, query)) return true
  return graphqlDocumentMayMutate(query)
}

/** URL-query or form-urlencoded GraphQL params; every `query` × `extensions` pairing a server may pick is checked. */
function graphqlParamsMayMutate(params: URLSearchParams): boolean {
  const extensions = params.getAll('extensions')
  const queries = params.getAll('query')
  const exts: Array<string | undefined> = extensions.length > 0 ? extensions : [undefined]
  if (queries.length === 0) return exts.some(ext => graphqlEnvelopeMayMutate({ extensions: ext }))
  return queries.some(query => exts.some(ext => graphqlEnvelopeMayMutate({ query, extensions: ext })))
}

/**
 * Lease-side GraphQL body class: `mutation` = a document/persisted query that may run a non-`query` operation
 * (or an unverified request on a GraphQL mount/media type); `ambiguous` = a JSON root the strict validator
 * rejects (duplicate/escaped keys, malformed), which may hide an operation and therefore fails closed.
 */
function classifyGraphqlBodyForLease(
  pathAndQuery: string,
  body: string | null | undefined,
  headers?: Record<string, string>,
  options?: { confirmedEndpoints?: readonly string[]; origin?: string; method?: string },
): 'none' | 'mutation' | 'ambiguous' {
  const trimmed = (body ?? '').trim()
  const contentType = leaseHeaderLookup(headers, 'content-type').toLowerCase()
  if (isGraphqlPathForLease(pathAndQuery) || contentType.includes('application/graphql')) {
    return isVerifiedReadOnlyGraphqlQuery(pathAndQuery, body ?? null, headers, options) ? 'none' : 'mutation'
  }
  // GraphQL-over-HTTP servers also read `query` / `extensions` URL params on POST.
  const queryAt = pathAndQuery.indexOf('?')
  const search = queryAt >= 0 ? (pathAndQuery.slice(queryAt + 1).split('#', 1)[0] ?? '') : ''
  if (search && graphqlParamsMayMutate(new URLSearchParams(search))) return 'mutation'
  if (!trimmed) return 'none'
  // Over-cap bodies are refused structurally before this runs; never classify a partial view as safe.
  if (trimmed.length > LEASE_BODY_SCAN_MAX_CHARS) return 'ambiguous'
  let mayMutate: boolean
  if (trimmed[0] === '{' || trimmed[0] === '[') {
    // Strict for object AND array roots: a duplicate `query` key must never let the last copy mask a mutation.
    const parsed = parseStrictJson(trimmed)
    if (parsed === undefined) return 'ambiguous'
    mayMutate = (Array.isArray(parsed) ? parsed : [parsed]).some(graphqlEnvelopeMayMutate)
  } else if (contentType.split(';', 1)[0]!.trim() === 'application/x-www-form-urlencoded') {
    mayMutate = graphqlParamsMayMutate(new URLSearchParams(trimmed))
  } else {
    mayMutate = graphqlDocumentMayMutate(trimmed)
  }
  return mayMutate ? 'mutation' : 'none'
}

const hasJsonRpcEnvelope = (parsed: unknown): boolean =>
  (Array.isArray(parsed) ? (parsed as unknown[]) : [parsed])
    .some(it => Boolean(it && typeof it === 'object' && !Array.isArray(it) && 'jsonrpc' in it))
/** Lenient decode of a strict-rejected body; undecodable JSON-shaped text fails closed. */
function decodesToJsonRpcEnvelope(text: string): boolean {
  try { return hasJsonRpcEnvelope(JSON.parse(text)) } catch { return true }
}
/** Lease-side JSON-RPC envelope parse; like admission, a method name never proves a read. */
function classifyJsonRpcForLease(
  body: string | null | undefined,
  headers?: Record<string, string>,
): 'none' | 'mutation' | 'destructive' | 'malformed' {
  const trimmed = (body ?? '').trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[') || trimmed.length > LEASE_BODY_SCAN_MAX_CHARS) return 'none'
  const contentType = leaseHeaderLookup(headers, 'content-type').toLowerCase()
  if (contentType && !contentType.includes('json')) return 'none'
  // No textual pre-filter: an escaped key (`"j\\u0073onrpc"`) only reveals `jsonrpc` once decoded. A strict rejection whose
  // lenient decode is a JSON-RPC envelope (or undecodable) is malformed; other rejections fall to the body scan.
  const parsed = parseStrictJson(trimmed)
  if (parsed === undefined) return decodesToJsonRpcEnvelope(trimmed) ? 'malformed' : 'none'
  if (!hasJsonRpcEnvelope(parsed)) return 'none'
  const items = Array.isArray(parsed) ? parsed : [parsed]
  for (const item of items) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return 'malformed'
    const rec = item as Record<string, unknown>
    if (rec.jsonrpc !== '2.0' || typeof rec.method !== 'string' || !rec.method.trim()) return 'malformed'
    if (hasDestructiveActionToken(rec.method.trim())) return 'destructive'
  }
  return 'mutation'
}

type LeaseGraphqlBody = ReturnType<typeof classifyGraphqlBodyForLease>
type LeaseJsonRpcBody = ReturnType<typeof classifyJsonRpcForLease>

function classifyLeaseMutationCarriers(
  input: LeaseEligibilityInput,
  pathAndQuery: string,
  effectiveMethod: string,
): { jsonRpc: LeaseJsonRpcBody; graphqlBody: LeaseGraphqlBody } {
  const jsonRpc: LeaseJsonRpcBody =
    input.mutationKind === 'jsonrpc_destructive' ? 'destructive'
    : input.mutationKind === 'jsonrpc_malformed' ? 'malformed'
    : input.mutationKind === 'jsonrpc_mutation' ? 'mutation'
    : classifyJsonRpcForLease(input.body ?? null, input.headers)
  const graphqlBody: LeaseGraphqlBody =
    input.mutationKind === 'graphql_mutation_or_unverified' ? 'mutation'
    : classifyGraphqlBodyForLease(pathAndQuery, input.body ?? null, input.headers, {
      ...(input.confirmedGraphqlEndpoints !== undefined ? { confirmedEndpoints: input.confirmedGraphqlEndpoints } : {}),
      ...(input.origin ? { origin: input.origin } : {}),
      method: effectiveMethod,
    })
  return { jsonRpc, graphqlBody }
}

/** Query- and body-carrier refusal shared by the broad-scope lease tail and `evaluateLeaseCarrierEligibility`. */
function leaseCarrierRefusal(
  jsonRpc: LeaseJsonRpcBody,
  graphqlBody: LeaseGraphqlBody,
  pathAndQuery: string,
  input: LeaseEligibilityInput,
): LeaseEligibilityResult | null {
  if (graphqlBody === 'mutation') {
    return {
      eligible: false,
      code: 'graphql_mutation',
      reason: 'GraphQL mutations are ineligible for prefix and host leases.',
    }
  }
  if (jsonRpc === 'destructive' || jsonRpc === 'malformed' || jsonRpc === 'mutation') {
    return {
      eligible: false,
      code: 'jsonrpc_mutation',
      reason: 'JSON-RPC mutations and destructive methods are ineligible for prefix and host leases.',
    }
  }
  // Fail closed (R2 L01 P0-1): only fully scanned `safe` query + body carriers are lease-eligible; strict-JSON
  // rejections (`ambiguous`) and budget-exhausted walks (`unscannable`) escalate like destructive ones.
  const bodyScan = scanLeaseCarriers(pathAndQuery, input.body ?? null, input.headers)
  switch (bodyScan.kind) {
    case 'safe':
      break
    case 'destructive':
      return {
        eligible: false,
        code: 'body_destructive_mutation',
        reason: `Query- or body-carried destructive or privilege fields are ineligible for prefix and host leases (${bodyScan.reason}).`,
      }
    case 'ambiguous':
    case 'unscannable':
      return {
        eligible: false,
        code: 'body_unscannable',
        reason: `Ambiguous or unscannable request carriers are never lease-authorized (${bodyScan.kind}: ${bodyScan.reason}).`,
      }
    default: {
      const unhandled: never = bodyScan
      throw new Error(`Unhandled lease body scan result: ${JSON.stringify(unhandled)}`)
    }
  }

  return null
}

/**
 * Carrier-only half of `evaluateLeaseEligibility`: GraphQL / JSON-RPC mutations and query- or body-carried
 * destructive, privilege or unscannable fields. `evaluateLeaseEligibility` short-circuits on method / path / floor
 * refusals before it reaches these checks, so any caller that admits a request over one of those refusal codes
 * must clear this predicate too (fail closed: the codes it returns are never admissible).
 */
export function evaluateLeaseCarrierEligibility(input: LeaseEligibilityInput): LeaseEligibilityResult {
  const pathAndQuery = input.pathAndQuery || '/'
  const effectiveMethod = (input.effectiveMethod ?? input.method ?? '').trim().toUpperCase()
  const { jsonRpc, graphqlBody } = classifyLeaseMutationCarriers(input, pathAndQuery, effectiveMethod)
  return leaseCarrierRefusal(jsonRpc, graphqlBody, pathAndQuery, input) ?? { eligible: true }
}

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
