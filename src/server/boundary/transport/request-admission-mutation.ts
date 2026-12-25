/**
 * Method / GraphQL / JSON-RPC mutation classification for request admission (H-3 parity, never regex-only).
 * JSON-RPC framing is read by the one carrier reader approval leases use (`readJsonRpcCarrier`). `classifyRequestMutation`
 * is the sole mutation-kind source for admission AND the Tier-3 approval judge (leaf module: no cycle).
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import {
  detectMethodOverride,
  isReadOnlyEgressRequest,
  isVerifiedReadOnlyGraphqlQuery,
} from '../../core/scope/policy.ts'
import type {
  JsonRpcInspection,
  RequestMutationClassification,
  RequestMutationKind,
} from './request-admission-types.ts'
import type { MultipartBodyPart } from './approval-judge.ts'
import { MAX_KEYWORD_SCAN_CHARS } from './approval-judge-request-shape.ts'
import { readJsonRpcCarrier } from '../../approval-lease-carriers.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { requestRepresentationFacts } from '../../core/http/representation-facts.ts'

/**
 * Admission view of the shared JSON-RPC carrier reading. A compressed body is opaque here (its own mutation kind).
 * Duplicate keys, escaped envelope keys, mixed batches, or malformed frames fail closed.
 */
export function inspectJsonRpcPayload(
  body: string | null | undefined,
  headers?: HeaderBag,
): JsonRpcInspection {
  const carrier = requestRepresentationFacts(headers).isCompressed
    ? ({ kind: 'none' } as const)
    : readJsonRpcCarrier(body, headers)
  const isJsonRpc = carrier.kind !== 'none'
  return {
    isJsonRpc,
    malformed: carrier.kind === 'malformed',
    methods: carrier.kind === 'calls' ? carrier.methods : [],
    hasDestructiveMethod: carrier.kind === 'calls' && carrier.hasDestructiveMethod,
    // Fail-closed: a body-carried procedure is never a read.
    hasMutationMethod: isJsonRpc,
  }
}

/**
 * True when the protocol codec decodes the whole request (URL carriers + headers + body) as GraphQL. A label only: every
 * caller is already state-changing, and an over-cap body is a structural mutation that is never decoded.
 */
function carriesGraphqlOperation(input: {
  method: string
  pathAndQuery: string
  body?: string | null | undefined
  headers?: HeaderBag
}): boolean {
  if ((input.body?.length ?? 0) > MAX_KEYWORD_SCAN_CHARS) return false
  const { transport } = decodeProtocolRequest({
    method: input.method,
    path: input.pathAndQuery,
    headers: input.headers ?? undefined,
    body: input.body ?? undefined,
  })
  return transport === 'graphql'
}

export function classifyRequestMutation(input: {
  origin?: CanonicalOrigin | undefined
  method: string
  pathAndQuery: string
  body?: string | null | undefined
  headers?: HeaderBag
  multipartParts?: readonly MultipartBodyPart[] | undefined
  confirmedGraphqlEndpoints?: readonly string[] | undefined
}): RequestMutationClassification {
  const method = (input.method || 'GET').toUpperCase()
  const override = detectMethodOverride({
    method,
    ...(input.pathAndQuery !== undefined ? { pathAndQuery: input.pathAndQuery } : {}),
    ...(input.headers != null ? { headers: input.headers } : {}),
    body: input.body ?? null,
  })
  const effectiveMethod = override.effectiveMethod
  const hasMultipartParts = Array.isArray(input.multipartParts) && input.multipartParts.length > 0
  const representation = requestRepresentationFacts(input.headers)
  const hasMultipart = hasMultipartParts || representation.mediaType.startsWith('multipart/')
  const hasCompressedBody = representation.isCompressed
  const hasOverCapBody = override.bodyExceedsScanWindow
  const overrideScanIncomplete = override.scanIncomplete
  const hasOverrideRisk = override.hasOverrideRisk || hasCompressedBody
  const isReadOnlyHttp =
    !hasMultipart && !hasOverrideRisk && isReadOnlyEgressRequest({ ...input, method }, override)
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
    isVerifiedReadOnlyGraphqlQuery(
      input.pathAndQuery,
      input.body ?? null,
      input.headers ?? undefined,
      {
        ...(input.confirmedGraphqlEndpoints !== undefined
          ? { confirmedEndpoints: input.confirmedGraphqlEndpoints }
          : {}),
        ...(input.origin ? { origin: input.origin } : {}),
        method: effectiveMethod,
      },
    )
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

  // A read verb only reaches here when its URL may run a non-read document: label its GraphQL carrier like a POST's.
  if (
    (method === 'POST' || isBodilessReadMethod(method)) &&
    carriesGraphqlOperation({ ...input, method })
  ) {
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

  const jsonRpc = inspectJsonRpcPayload(input.body ?? null, input.headers ?? undefined)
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
