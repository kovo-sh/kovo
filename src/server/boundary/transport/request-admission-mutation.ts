/**
 * Method / GraphQL / JSON-RPC mutation classification for request admission (H-3 parity, never regex-only).
 * The strict JSON validator is injected via `RequestMutationHost`; `classifyRequestMutation` binds the canonical
 * host and is the sole mutation-kind source for admission AND the Tier-3 approval judge (leaf module: no cycle).
 */
import {
  detectMethodOverride,
  isReadOnlyHttpMethod,
  isVerifiedReadOnlyGraphqlQuery,
} from '../../core/scope/policy.ts'
import { validateStrictJson } from '../../core/scope/policy-strict-json.ts'
import type {
  JsonRpcInspection,
  RequestMutationClassification,
  RequestMutationHost,
  RequestMutationKind,
} from './request-admission-types.ts'
import type { MultipartBodyPart } from './approval-judge.ts'
import { MAX_KEYWORD_SCAN_CHARS } from './approval-judge-request-shape.ts'
import { parseGraphqlExecutableDocument } from '../../core/graphql/lexer.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { hasDestructiveActionToken } from '../../approval-pattern.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'

/**
 * Strictly parses a JSON-RPC 2.0 single or batch payload without regex-only body sniffing.
 * Duplicate keys, escaped envelope keys, mixed batches, or malformed frames fail closed.
 */
export function inspectJsonRpcPayloadWith(
  host: RequestMutationHost,
  body: string | null | undefined,
  headers?: Record<string, string>,
): JsonRpcInspection {
  const empty: JsonRpcInspection = {
    isJsonRpc: false,
    malformed: false,
    methods: [],
    hasDestructiveMethod: false,
    hasMutationMethod: false,
  }
  const trimmed = (body ?? '').trim()
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return empty

  const contentType = headerLookup(headers, 'content-type').toLowerCase()
  const contentEncoding = headerLookup(headers, 'content-encoding').trim()
  if (contentEncoding && !/^identity$/i.test(contentEncoding)) return empty
  if (contentType && !contentType.includes('json')) return empty

  const looksJsonRpcHint = /"jsonrpc"|"\\u006a/i.test(trimmed)
  if (!host.validateStrictJsonValue(trimmed)) {
    return looksJsonRpcHint
      ? { ...empty, isJsonRpc: true, malformed: true, hasMutationMethod: true }
      : empty
  }

  let parsed: unknown
  try {
    parsed = JSON.parse(trimmed)
  } catch {
    return looksJsonRpcHint
      ? { ...empty, isJsonRpc: true, malformed: true, hasMutationMethod: true }
      : empty
  }

  const items = Array.isArray(parsed) ? parsed : [parsed]
  if (items.length === 0) return empty

  const hasAnyJsonRpcField = items.some(
    item => item !== null && typeof item === 'object' && !Array.isArray(item) && 'jsonrpc' in item,
  )
  if (!hasAnyJsonRpcField) return empty

  const malformedRpc: JsonRpcInspection = {
    ...empty,
    isJsonRpc: true,
    malformed: true,
    hasMutationMethod: true,
  }
  // One authoritative decode: the shared protocol codec owns JSON-RPC framing. A JSON-RPC-marked envelope the codec
  // does not decode as JSON-RPC (mixed batch, non-call item, invalid method, another transport claiming it) or whose
  // batch overflows the codec's decoded calls is undecodable: fail closed as malformed (mutating).
  const decoded = decodeProtocolRequest({ method: 'POST', path: '/', headers, body: parsed })
  if (decoded.transport !== 'jsonrpc') return malformedRpc
  const operations = decoded.subOperations ?? [decoded.opId]
  if (operations.length !== items.length) return malformedRpc
  const methods: string[] = []
  for (const op of operations) {
    if (!op.startsWith(JSONRPC_OP_PREFIX)) return malformedRpc
    methods.push(op.slice(JSONRPC_OP_PREFIX.length))
  }
  return {
    isJsonRpc: true,
    malformed: false,
    methods,
    hasDestructiveMethod: methods.some(methodSpellsDestructiveAction),
    // Fail-closed: the codec never decodes a body-carried procedure as a read.
    hasMutationMethod: !decoded.isReadOperation,
  }
}

const JSONRPC_OP_PREFIX = 'jsonrpc:'

/**
 * Destructive-action escalation for one decoded JSON-RPC method via the shared verb predicate (no method wordlist).
 * Case-delimited identifiers (`ui.dropdownOptions`, `undeleteDraft`) are judged on their whole tokens. A segment with
 * no internal word boundary (`deleteaccount`, `DELETEUSER`, `Removeprunedfunds`) cannot be tokenized, so every leading
 * run of it is a candidate verb (fails closed, matching the verb-at-segment-start reading of unsegmented names).
 */
function methodSpellsDestructiveAction(method: string): boolean {
  if (hasDestructiveActionToken(method)) return true
  for (const segment of method.split(/[^A-Za-z0-9]+/)) {
    if (!segment || /[a-z0-9][A-Z]|[A-Z][A-Z][a-z]/.test(segment)) continue
    for (let end = 1; end < segment.length; end++) {
      if (hasDestructiveActionToken(segment.slice(0, end))) return true
    }
  }
  return false
}

function headerLookup(headers: Record<string, string> | undefined, name: string): string {
  return headers?.[name.toLowerCase()] ?? ''
}

/**
 * True when the body carries an executable GraphQL document per the single spec parser: a raw `application/graphql`
 * document, or a JSON `{ query }` envelope / batch. The URL path is never consulted (labels only; always state-changing).
 */
function carriesGraphqlDocument(body: string | null | undefined, contentType: string): boolean {
  const trimmed = (body ?? '').trim()
  if (!trimmed || trimmed.length > MAX_KEYWORD_SCAN_CHARS) return false
  if ((contentType.split(';', 1)[0] ?? '').trim().toLowerCase() === 'application/graphql')
    return parseGraphqlExecutableDocument(trimmed, null).ok
  const parsed = safeJsonParse<unknown>(trimmed, null)
  return (Array.isArray(parsed) ? parsed : [parsed]).some(
    item =>
      typeof item === 'object' &&
      item !== null &&
      typeof (item as { query?: unknown }).query === 'string' &&
      parseGraphqlExecutableDocument((item as { query: string }).query, null).ok,
  )
}

export function classifyRequestMutationWith(
  host: RequestMutationHost,
  input: {
    origin?: string | undefined
    method: string
    pathAndQuery: string
    body?: string | null | undefined
    headers?: Record<string, string> | undefined
    multipartParts?: readonly MultipartBodyPart[] | undefined
    confirmedGraphqlEndpoints?: readonly string[] | undefined
  },
): RequestMutationClassification {
  const method = (input.method || 'GET').toUpperCase()
  const override = detectMethodOverride({
    method,
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers !== undefined ? { headers: input.headers } : {}),
    body: input.body ?? null,
  })
  const effectiveMethod = override.effectiveMethod
  const hasMultipartParts = Array.isArray(input.multipartParts) && input.multipartParts.length > 0
  const contentType = headerLookup(input.headers, 'content-type')
  const contentEncoding = headerLookup(input.headers, 'content-encoding').trim()
  const hasMultipartContentType = /^\s*multipart\//i.test(contentType)
  const hasMultipart = hasMultipartParts || hasMultipartContentType
  const hasCompressedBody = contentEncoding !== '' && !/^identity$/i.test(contentEncoding)
  const hasOverCapBody = override.bodyExceedsScanWindow
  const overrideScanIncomplete = override.scanIncomplete
  const hasOverrideRisk = override.hasOverrideRisk || hasCompressedBody
  const isReadOnlyHttp =
    !hasMultipart && !hasOverrideRisk && isReadOnlyHttpMethod(effectiveMethod, input.body ?? null)
  // R2-H-1 / R3-H-1(b): Treat override carriers, over-cap bodies (>64 KiB), unscannable bodies,
  // effective DELETE verbs, multipart uploads, and compressed bodies as structural mutations so
  // auto_review gates and durable route leases can never be bypassed.
  const isStructuralMutation =
    method === 'DELETE' ||
    effectiveMethod === 'DELETE' ||
    override.hasOverride ||
    hasOverCapBody ||
    overrideScanIncomplete ||
    hasOverrideRisk ||
    hasMultipart ||
    hasCompressedBody
  const overrideMeta = {
    effectiveMethod,
    hasMethodOverride: override.hasOverride,
    hasOverCapBody,
    overrideScanIncomplete,
    hasOverrideRisk,
    ...(override.carriers.length > 0 ? { methodOverrideCarriers: override.carriers } : {}),
  }

  if (isReadOnlyHttp) {
    return {
      kind: 'read_only_http',
      ...overrideMeta,
      isReadOnly: true,
      isVerifiedGraphqlRead: false,
      isStateChanging: false,
      isStructuralMutation: false,
      hasMultipart: false,
      hasCompressedBody,
      isJsonRpc: false,
    }
  }

  if (hasMultipart) {
    return {
      kind: 'multipart_upload',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation: true,
      hasMultipart: true,
      hasCompressedBody,
      isJsonRpc: false,
    }
  }

  if (hasCompressedBody) {
    return {
      kind: 'compressed_mutation',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation: true,
      hasMultipart: false,
      hasCompressedBody: true,
      isJsonRpc: false,
    }
  }

  if (
    !hasOverrideRisk &&
    method === 'POST' &&
    isVerifiedReadOnlyGraphqlQuery(input.pathAndQuery, input.body ?? null, input.headers, {
      ...(input.confirmedGraphqlEndpoints !== undefined
        ? { confirmedEndpoints: input.confirmedGraphqlEndpoints }
        : {}),
      ...(input.origin ? { origin: input.origin } : {}),
      method: effectiveMethod,
    })
  ) {
    return {
      kind: 'graphql_readonly_query',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: true,
      isStateChanging: false,
      isStructuralMutation: false,
      hasMultipart: false,
      hasCompressedBody: false,
      isJsonRpc: false,
    }
  }

  if (method === 'POST' && carriesGraphqlDocument(input.body, contentType)) {
    return {
      kind: 'graphql_mutation_or_unverified',
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation,
      hasMultipart: false,
      hasCompressedBody: false,
      isJsonRpc: false,
    }
  }

  const jsonRpc = host.inspectJsonRpcPayload(input.body ?? null, input.headers)
  if (jsonRpc.isJsonRpc) {
    // Fail-closed: JSON-RPC POSTs remain state-changing at the HTTP/approval boundary so they
    // never bypass prod_readonly or Tier-3 approval hooks, while preserving strict sub-classification.
    const kind: RequestMutationKind = jsonRpc.malformed
      ? 'jsonrpc_malformed'
      : jsonRpc.hasDestructiveMethod
        ? 'jsonrpc_destructive'
        : 'jsonrpc_mutation'
    return {
      kind,
      ...overrideMeta,
      isReadOnly: false,
      isVerifiedGraphqlRead: false,
      isStateChanging: true,
      isStructuralMutation: isStructuralMutation || jsonRpc.hasDestructiveMethod,
      hasMultipart: false,
      hasCompressedBody: false,
      isJsonRpc: true,
      jsonRpcMethods: jsonRpc.methods,
    }
  }

  return {
    kind: 'http_mutation',
    ...overrideMeta,
    isReadOnly: false,
    isVerifiedGraphqlRead: false,
    isStateChanging: true,
    isStructuralMutation,
    hasMultipart: false,
    hasCompressedBody: false,
    isJsonRpc: false,
  }
}

/** Strict object/array JSON validation bounded by the admission keyword-scan window (fails closed above it). */
function validateStrictJsonValue(raw: string): boolean {
  return raw.trim().length <= MAX_KEYWORD_SCAN_CHARS && validateStrictJson(raw)
}

const REQUEST_MUTATION_HOST: RequestMutationHost = Object.freeze({
  validateStrictJsonValue,
  inspectJsonRpcPayload,
})

/**
 * Strictly parses a JSON-RPC 2.0 single or batch payload without regex-only body sniffing.
 * Duplicate keys, escaped envelope keys, mixed batches, or malformed frames fail closed.
 */
export function inspectJsonRpcPayload(
  body: string | null | undefined,
  headers?: Record<string, string>,
): JsonRpcInspection {
  return inspectJsonRpcPayloadWith(REQUEST_MUTATION_HOST, body, headers)
}

export function classifyRequestMutation(
  input: Parameters<typeof classifyRequestMutationWith>[1],
): RequestMutationClassification {
  return classifyRequestMutationWith(REQUEST_MUTATION_HOST, input)
}
