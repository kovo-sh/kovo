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
import { parseStrictJson, validateStrictJson } from './core/scope/policy-strict-json.ts'
import { isDocumentBoundApqExtension } from './core/scope/policy-graphql.ts'
import { parseGraphqlExecutableDocument } from './core/graphql/lexer.ts'
import type { EnvironmentMode } from './core/scope/policy.ts'
import {
  LEASE_BODY_SCAN_MAX_CHARS,
  readLeaseMultipart,
  scanLeaseBody,
} from './core/scope/lease-body-walk.ts'
import type { LeaseBodyScanResult } from './core/scope/lease-body-walk.ts'
import type { HeaderBag } from './core/http/header-read.ts'
import { requestRepresentationFacts } from './core/http/representation-facts.ts'
import { parseWireJsonText } from './core/json/wire-json.ts'
import { decodeProtocolRequest } from './protocol/operation-ir.ts'
import type { MultipartPart } from './protocol/multipart-envelope.ts'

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

/** Lease multipart class: the shared envelope reading, plus the caller's own `hasMultipart` fact for a body-less check. */
export function detectLeaseMultipartKind(input: {
  headers?: Record<string, string>
  hasMultipart?: boolean
  body?: string | null
}): 'none' | 'multipart' | 'malformed_multipart' {
  const reading = readLeaseMultipart(input.body, leaseHeaderLookup(input.headers, 'content-type'))
  if (reading.kind === 'malformed') return 'malformed_multipart'
  return reading.kind === 'parts' || input.hasMultipart ? 'multipart' : 'none'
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

/** GraphQL carried by multipart fields: `operations` (multipart request spec) or plain `query` / `extensions` fields. */
function classifyGraphqlPartsForLease(
  parts: readonly MultipartPart[],
): 'none' | 'mutation' | 'ambiguous' {
  const params = new URLSearchParams()
  let ambiguous = false
  for (const { name, rawBody } of parts) {
    if (name === 'query' || name === 'extensions') params.append(name, rawBody)
    const value = rawBody.trim()
    if (name !== 'operations' || (value[0] !== '{' && value[0] !== '[')) continue
    const parsed = parseStrictJson(value)
    if (parsed === undefined) ambiguous = true
    else if ((Array.isArray(parsed) ? parsed : [parsed]).some(graphqlEnvelopeMayMutate))
      return 'mutation'
  }
  if (graphqlParamsMayMutate(params)) return 'mutation'
  return ambiguous ? 'ambiguous' : 'none'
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
  // The multipart boundary is case-sensitive: only media-type checks read the lower-cased spelling.
  const contentTypeRaw = leaseHeaderLookup(headers, 'content-type')
  const contentType = contentTypeRaw.toLowerCase()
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
  const multipart = readLeaseMultipart(body, contentTypeRaw)
  if (multipart.kind === 'malformed') return 'ambiguous'
  if (multipart.kind === 'parts') {
    const verdict = classifyGraphqlPartsForLease(multipart.parts)
    if (multipart.declared || verdict !== 'none') return verdict
  }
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

/** One JSON-RPC reading of a request body, shared by request admission and approval leases. */
export type JsonRpcCarrier =
  | { readonly kind: 'none' }
  | { readonly kind: 'malformed' }
  | { readonly kind: 'calls'; readonly methods: string[]; readonly hasDestructiveMethod: boolean }

const JSON_RPC_MEDIA_TYPE = 'application/json-rpc'

/** The quoted `jsonrpc` token in text no JSON reading exists for, `\uXXXX` spellings decoded (an escaped quote is prose). */
function spellsJsonRpcMarker(text: string): boolean {
  const [head = '', ...escaped] = text.split('\\u')
  const decoded = escaped.map(part => {
    const unit = part.length < 4 ? Number.NaN : Number(`0x${part.slice(0, 4)}`)
    return Number.isNaN(unit) ? `\\u${part}` : String.fromCharCode(unit) + part.slice(4)
  })
  return (head + decoded.join('')).includes('"jsonrpc"')
}

/**
 * Reads a `{` / `[` body as JSON-RPC through the lossless wire parser and the shared protocol codec, whatever its
 * `Content-Type` claims: servers parse JSON-RPC sent as `text/plain`. An envelope is JSON-RPC once any member carries a
 * decoded `jsonrpc` key (`"j\u0073onrpc"` included) or the media type declares it (1.0 has no marker). Fails closed as
 * `malformed`: undecodable text (it may hide an envelope; under a declared non-JSON type only when it spells the marker),
 * a strict-JSON rejection, and any envelope the codec does not decode completely (mixed or over-long batch, invalid
 * method, another transport).
 */
export function readJsonRpcCarrier(
  body: string | null | undefined,
  headers?: HeaderBag,
): JsonRpcCarrier {
  const trimmed = (body ?? '').trim()
  if (trimmed[0] !== '{' && trimmed[0] !== '[') return { kind: 'none' }
  const { contentType, mediaType } = requestRepresentationFacts(headers)
  const wire = parseWireJsonText(trimmed)
  if (wire.kind === 'invalid_or_truncated') {
    const declaredNonJson = contentType !== '' && !contentType.toLowerCase().includes('json')
    return { kind: declaredNonJson && !spellsJsonRpcMarker(trimmed) ? 'none' : 'malformed' }
  }
  // Repeated keys never change which keys exist, so either reading shows the marker; the strict check refuses it below.
  const value = wire.kind === 'unique' ? wire.value : wire.lastWins
  const items: readonly unknown[] = Array.isArray(value) ? value : [value]
  const framed =
    mediaType === JSON_RPC_MEDIA_TYPE ||
    items.some(it => it !== null && typeof it === 'object' && Object.hasOwn(it, 'jsonrpc'))
  if (!framed) return { kind: 'none' }
  if (trimmed.length > LEASE_BODY_SCAN_MAX_CHARS || !validateStrictJson(trimmed))
    return { kind: 'malformed' }
  const decoded = decodeProtocolRequest({
    method: 'POST',
    path: '/',
    headers: headers ?? undefined,
    body: value,
  })
  if (decoded.transport !== 'jsonrpc') return { kind: 'malformed' }
  const methods = decoded.calls.flatMap(c => (c.kind === 'call' ? [c.method] : []))
  // An undecodable member or a call past the decode bound leaves fewer methods than members.
  if (methods.length !== items.length) return { kind: 'malformed' }
  return { kind: 'calls', methods, hasDestructiveMethod: methods.some(hasDestructiveActionToken) }
}

/** Lease-side JSON-RPC class; like admission, a method name never proves a read. */
function jsonRpcLeaseClass(carrier: JsonRpcCarrier): LeaseJsonRpcBody {
  if (carrier.kind !== 'calls') return carrier.kind
  return carrier.hasDestructiveMethod ? 'destructive' : 'mutation'
}

type LeaseGraphqlBody = ReturnType<typeof classifyGraphqlBodyForLease>
type LeaseJsonRpcBody = 'none' | 'mutation' | 'destructive' | 'malformed'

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
          : jsonRpcLeaseClass(readJsonRpcCarrier(input.body, input.headers))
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
