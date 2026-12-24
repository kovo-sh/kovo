/**
 * Lease-eligibility types and the request-carrier half of the lease predicate: classifies URL-query, body,
 * GraphQL, JSON-RPC, and multipart carriers for `evaluateLeaseEligibility` (`approval-pattern.ts`).
 */
import { hasDestructiveActionToken, isHighRiskCarrierKey } from '../domain/approval.ts'
import type { ApprovalLeaseScope } from '../domain/approval.ts'
import {
  detectMethodOverride,
  isReadOnlyEgressRequest,
  isReadOnlyHttpMethod,
  isVerifiedReadOnlyGraphqlQuery,
} from './core/scope/policy.ts'
import { parseStrictJson } from './core/scope/policy-strict-json.ts'
import { isDocumentBoundApqExtension } from './core/scope/policy-graphql.ts'
import { parseGraphqlExecutableDocument } from './core/graphql/lexer.ts'
import type { EnvironmentMode } from './core/scope/policy.ts'
import { LEASE_BODY_SCAN_MAX_CHARS, scanLeaseBody } from './core/scope/lease-body-walk.ts'
import type { LeaseBodyScanResult } from './core/scope/lease-body-walk.ts'

const LEASE_DESTRUCTIVE_BODY_ACTION_KEYS: Readonly<Record<string, true>> = {
  action: true,
  op: true,
  operation: true,
  command: true,
  cmd: true,
  method: true,
  type: true,
  intent: true,
  event: true,
  task: true,
  mutation: true,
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
    if (
      Object.hasOwn(LEASE_DESTRUCTIVE_BODY_ACTION_KEYS, norm) &&
      typeof rawVal === 'string' &&
      hasDestructiveActionToken(rawVal)
    ) {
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
    return {
      kind: 'unscannable',
      reason: `query exceeds LEASE_BODY_SCAN_MAX_CHARS (${LEASE_BODY_SCAN_MAX_CHARS})`,
    }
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
function scanLeaseCarriers(
  pathAndQuery: string,
  body: string | null | undefined,
  headers?: Record<string, string>,
): LeaseBodyScanResult {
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

export function leaseHeaderLookup(
  headers: Record<string, string> | undefined,
  name: string,
): string {
  if (!headers) return ''
  const lower = name.toLowerCase()
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v
  }
  return ''
}

export function detectLeaseMultipartKind(input: {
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
    ext !== null &&
    typeof ext === 'object' &&
    !Array.isArray(ext) &&
    Object.prototype.hasOwnProperty.call(ext, 'persistedQuery')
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
  return queries.some(query =>
    exts.some(ext => graphqlEnvelopeMayMutate({ query, extensions: ext })),
  )
}

/**
 * Lease-side GraphQL body class: `mutation` = a document/persisted query that may run a non-`query` operation
 * (or an unverified request on a GraphQL mount/media type); `ambiguous` = a JSON root the strict validator
 * rejects (duplicate/escaped keys, malformed), which may hide an operation and therefore fails closed.
 */
function classifyGraphqlBodyForLease(
  pathAndQuery: string,
  body: string | null | undefined,
  headers: Record<string, string> | undefined,
  options: { confirmedEndpoints?: readonly string[]; origin?: string; method: string },
): 'none' | 'mutation' | 'ambiguous' {
  const trimmed = (body ?? '').trim()
  const contentType = leaseHeaderLookup(headers, 'content-type').toLowerCase()
  // GraphQL-over-HTTP servers also read `query` / `extensions` URL params on POST: judged before any body verdict.
  const queryAt = pathAndQuery.indexOf('?')
  const search = queryAt >= 0 ? (pathAndQuery.slice(queryAt + 1).split('#', 1)[0] ?? '') : ''
  if (search && graphqlParamsMayMutate(new URLSearchParams(search))) return 'mutation'
  // A read verb takes the shared whole-request verdict; a body riding it is still judged below.
  if (isReadOnlyHttpMethod(options.method, body)) {
    if (!isReadOnlyEgressRequest({ method: options.method, pathAndQuery, headers, body }))
      return 'mutation'
    if (!trimmed) return 'none'
  }
  if (isGraphqlPathForLease(pathAndQuery) || contentType.includes('application/graphql')) {
    return isVerifiedReadOnlyGraphqlQuery(pathAndQuery, body ?? null, headers, options)
      ? 'none'
      : 'mutation'
  }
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
  (Array.isArray(parsed) ? (parsed as unknown[]) : [parsed]).some(it =>
    Boolean(it && typeof it === 'object' && !Array.isArray(it) && 'jsonrpc' in it),
  )
/** Lenient decode of a strict-rejected body; undecodable JSON-shaped text fails closed. */
function decodesToJsonRpcEnvelope(text: string): boolean {
  try {
    return hasJsonRpcEnvelope(JSON.parse(text))
  } catch {
    return true
  }
}
/** Lease-side JSON-RPC envelope parse; like admission, a method name never proves a read. */
function classifyJsonRpcForLease(
  body: string | null | undefined,
  headers?: Record<string, string>,
): 'none' | 'mutation' | 'destructive' | 'malformed' {
  const trimmed = (body ?? '').trim()
  if (
    !trimmed ||
    (trimmed[0] !== '{' && trimmed[0] !== '[') ||
    trimmed.length > LEASE_BODY_SCAN_MAX_CHARS
  )
    return 'none'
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
    if (rec.jsonrpc !== '2.0' || typeof rec.method !== 'string' || !rec.method.trim())
      return 'malformed'
    if (hasDestructiveActionToken(rec.method.trim())) return 'destructive'
  }
  return 'mutation'
}

type LeaseGraphqlBody = ReturnType<typeof classifyGraphqlBodyForLease>
type LeaseJsonRpcBody = ReturnType<typeof classifyJsonRpcForLease>

export function classifyLeaseMutationCarriers(
  input: LeaseEligibilityInput,
  pathAndQuery: string,
  effectiveMethod: string,
): { jsonRpc: LeaseJsonRpcBody; graphqlBody: LeaseGraphqlBody } {
  const jsonRpc: LeaseJsonRpcBody =
    input.mutationKind === 'jsonrpc_destructive'
      ? 'destructive'
      : input.mutationKind === 'jsonrpc_malformed'
        ? 'malformed'
        : input.mutationKind === 'jsonrpc_mutation'
          ? 'mutation'
          : classifyJsonRpcForLease(input.body ?? null, input.headers)
  const graphqlBody: LeaseGraphqlBody =
    input.mutationKind === 'graphql_mutation_or_unverified'
      ? 'mutation'
      : classifyGraphqlBodyForLease(pathAndQuery, input.body ?? null, input.headers, {
          ...(input.confirmedGraphqlEndpoints !== undefined
            ? { confirmedEndpoints: input.confirmedGraphqlEndpoints }
            : {}),
          ...(input.origin ? { origin: input.origin } : {}),
          method: effectiveMethod,
        })
  return { jsonRpc, graphqlBody }
}

/** Query- and body-carrier refusal shared by the broad-scope lease tail and `evaluateLeaseCarrierEligibility`. */
export function leaseCarrierRefusal(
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
      reason:
        'JSON-RPC mutations and destructive methods are ineligible for prefix and host leases.',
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
export function evaluateLeaseCarrierEligibility(
  input: LeaseEligibilityInput,
): LeaseEligibilityResult {
  const pathAndQuery = input.pathAndQuery || '/'
  const override = detectMethodOverride({
    method: input.method,
    pathAndQuery,
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    body: input.body ?? null,
  })
  if (input.hasMethodOverride || override.hasOverride) {
    return {
      eligible: false,
      code: 'non_overridable_structural',
      reason: 'Method-override carriers are never eligible for approval leases.',
    }
  }
  const effectiveMethod = (input.effectiveMethod ?? input.method ?? '').trim().toUpperCase()
  const { jsonRpc, graphqlBody } = classifyLeaseMutationCarriers(
    input,
    pathAndQuery,
    effectiveMethod,
  )
  return leaseCarrierRefusal(jsonRpc, graphqlBody, pathAndQuery, input) ?? { eligible: true }
}
