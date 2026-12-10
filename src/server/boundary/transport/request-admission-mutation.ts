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

const JSONRPC_DESTRUCTIVE_METHOD_RE =
  /(?:^|[./:_-])(?:delete|destroy|drop|purge|wipe|truncate|remove|revoke|reset|exec|eval|shell|shutdown|kill|nuke)(?:$|[./:_-]|[A-Z])/i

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

  const methods: string[] = []
  let malformed = false
  let hasDestructiveMethod = false
  let hasMutationMethod = false

  for (const item of items) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      malformed = true
      hasMutationMethod = true
      continue
    }
    const rec = item as Record<string, unknown>
    if (rec.jsonrpc !== '2.0' || typeof rec.method !== 'string' || !rec.method.trim()) {
      malformed = true
      hasMutationMethod = true
      continue
    }
    const rpcMethod = rec.method.trim()
    methods.push(rpcMethod)
    // Fail-closed: a method name never proves a read, so every JSON-RPC call is a mutation;
    // destructive verbs only escalate it further.
    hasMutationMethod = true
    if (JSONRPC_DESTRUCTIVE_METHOD_RE.test(rpcMethod)) hasDestructiveMethod = true
  }

  return {
    isJsonRpc: true,
    malformed,
    methods,
    hasDestructiveMethod,
    hasMutationMethod,
  }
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

const MAX_JSON_NESTING_DEPTH = 32

// ---------------------------------------------------------------------------
// Strict RFC 8259 JSON validator + canonical bound classifier (H-3 parity, never regex-only)
// ---------------------------------------------------------------------------

/**
 * Strict RFC 8259 JSON validator for object or array payloads:
 *  - rejects duplicate keys at every object depth,
 *  - rejects case-insensitive duplicate keys and backslash-escaped keys at envelope depth,
 *  - enforces bounded nesting depth and rejects trailing bytes.
 */
function validateStrictJsonValue(raw: string): boolean {
  const text = raw.trim()
  if (!text || text.length > MAX_KEYWORD_SCAN_CHARS) return false
  let i = 0
  const n = text.length

  const skipWs = () => {
    while (i < n) {
      const c = text.charCodeAt(i)
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i += 1
      else break
    }
  }

  const parseString = (): { value: string; hasEscape: boolean } | undefined => {
    if (text[i] !== '"') return undefined
    const start = i
    i += 1
    let hasEscape = false
    while (i < n) {
      const ch = text[i]!
      const code = text.charCodeAt(i)
      if (code < 0x20) return undefined
      if (ch === '\\') {
        hasEscape = true
        i += 1
        if (i >= n) return undefined
        const esc = text[i]!
        if (esc === 'u') {
          if (i + 4 >= n) return undefined
          for (let k = 1; k <= 4; k += 1) {
            if (!/[0-9a-fA-F]/.test(text[i + k]!)) return undefined
          }
          i += 5
        } else if ('"\\/bfnrt'.includes(esc)) {
          i += 1
        } else {
          return undefined
        }
        continue
      }
      if (ch === '"') {
        i += 1
        try {
          const decoded = JSON.parse(text.slice(start, i)) as unknown
          if (typeof decoded !== 'string') return undefined
          return { value: decoded, hasEscape }
        } catch {
          return undefined
        }
      }
      i += 1
    }
    return undefined
  }

  const parseValue = (depth: number, envelopeDepth: boolean): boolean => {
    if (depth > MAX_JSON_NESTING_DEPTH) return false
    skipWs()
    if (i >= n) return false
    const ch = text[i]!
    if (ch === '{') return parseObject(depth, envelopeDepth)
    if (ch === '[') {
      i += 1
      skipWs()
      if (i < n && text[i] === ']') {
        i += 1
        return true
      }
      while (i < n) {
        if (!parseValue(depth + 1, depth === 0)) return false
        skipWs()
        if (i < n && text[i] === ',') {
          i += 1
          continue
        }
        if (i < n && text[i] === ']') {
          i += 1
          return true
        }
        return false
      }
      return false
    }
    if (ch === '"') return parseString() !== undefined
    if (text.startsWith('true', i)) {
      i += 4
      return true
    }
    if (text.startsWith('false', i)) {
      i += 5
      return true
    }
    if (text.startsWith('null', i)) {
      i += 4
      return true
    }
    const numMatch = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(i))
    if (!numMatch) return false
    i += numMatch[0].length
    return true
  }

  const parseObject = (depth: number, envelopeDepth: boolean): boolean => {
    if (text[i] !== '{') return false
    i += 1
    skipWs()
    if (i < n && text[i] === '}') {
      i += 1
      return true
    }
    const seenExact = new Set<string>()
    const seenLower = envelopeDepth ? new Set<string>() : undefined
    while (i < n) {
      skipWs()
      const key = parseString()
      if (!key) return false
      if (envelopeDepth && key.hasEscape) return false
      if (seenExact.has(key.value)) return false
      seenExact.add(key.value)
      if (seenLower) {
        const lower = key.value.toLowerCase()
        if (seenLower.has(lower)) return false
        seenLower.add(lower)
      }
      skipWs()
      if (i >= n || text[i] !== ':') return false
      i += 1
      if (!parseValue(depth + 1, false)) return false
      skipWs()
      if (i < n && text[i] === ',') {
        i += 1
        continue
      }
      if (i < n && text[i] === '}') {
        i += 1
        return true
      }
      return false
    }
    return false
  }

  skipWs()
  if (i >= n || (text[i] !== '{' && text[i] !== '[')) return false
  if (!parseValue(0, text[i] === '{')) return false
  skipWs()
  return i === n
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
