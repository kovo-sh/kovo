/**
 * Media-Type + Protocol Envelope `SlotTree` decoder (Council 8 Wave 2) — public facade.
 *
 * Strictly non-kernel: never imported by `src/server/kernel/*` or `src/server/protocol/operation-ir.ts`.
 * Pure, synchronous, zero I/O, zero external dependencies, static regex literals only. This module owns
 * the public types + REST core (path, query, JSON / Next-Flight array / form bodies); GraphQL lives in
 * `slot-codec-graphql.ts`, and shared JSON-tree primitives + multipart / tRPC in `slot-codec-framings.ts`
 * (runtime imports stay acyclic: facade -> graphql -> framings; siblings import only types from here).
 *
 * Decode only: a request reads as one tree of addressed slots beside its framing (multipart boundaries, GraphQL
 * document, Next.js Flight `$ACTION_*` / `$K*` sentinels, tRPC SuperJSON `meta` and batch indices); the request itself
 * is never rewritten here.
 */
import {
  buildGraphqlJsonBody,
  buildGraphqlQueryArgsNode,
  buildGraphqlRawBody,
  decodeGraphqlJsonFraming,
  detectGraphqlFormat,
  graphqlOperationNameOfEntries,
  scanGraphqlInlineLiteralSpans,
} from './slot-codec-graphql.ts'
import {
  buildHeaderSlots, buildJsonRpcBody, buildJsonSubtree, buildMultipartBody, buildTrpcPayloadNode,
  decodeComponentSafe, decodeMultipartFraming, decodeTrpcFraming, detectJsonRpcFormat, detectTrpcFormat,
  isPlainObj, MAX_SLOT_BODY_BYTES, normalizeHeaderNameSet, occurrenceSlotPath, parseJsonSafe,
  registerGroup, registerLeaf,
} from './slot-codec-framings.ts'
import { multipartBoundaryOf } from './codecs/rest.ts'
import { placeholderName } from '../core/url/route-template.ts'

export type WireEnvelopeFormat =
  | 'json'
  | 'jsonrpc'
  | 'form-urlencoded'
  | 'multipart'
  | 'graphql-json'
  | 'graphql-raw'
  | 'next-flight-array'
  | 'next-flight-multipart'
  | 'trpc-json'
  | 'trpc-superjson'
  | 'trpc-batch'
  | 'empty'

export type SlotLocation = 'path' | 'query' | 'body' | 'header'

export type SlotValue = string | number | boolean | null

export interface SlotNode {
  readonly path: string
  readonly name: string
  readonly location: SlotLocation
  readonly kind: 'scalar' | 'object' | 'array' | 'file'
  readonly value?: SlotValue
  readonly mutable: boolean
  readonly children?: readonly SlotNode[]
  readonly meta?: Readonly<Record<string, unknown>>
}

export interface WireEnvelopeInput {
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly transport?: string
  readonly pathTemplate?: string
  /** Explicit non-RFC header names allowed as mutable header slots (default: none). */
  readonly allowHeaderNames?: ReadonlySet<string>
  /** Caller-declared credential header names forced immutable alongside RFC auth headers. */
  readonly credentialHeaders?: ReadonlySet<string>
}

export interface RawKeyValueEntry {
  readonly rawKey: string
  readonly key: string
  readonly rawValue: string
  readonly value: string
  readonly jsonRoot?: unknown
  readonly jsonKind?: 'trpc' | 'graphql_vars'
  readonly graphqlQueryText?: string
  readonly graphqlSpans?: readonly GraphqlLiteralSpan[]
}

export interface MultipartPartFrame {
  readonly rawHeaders: string
  readonly headerSeparator: string
  readonly name: string
  readonly filename?: string
  readonly partContentType?: string
  readonly rawBody: string
  readonly isFile: boolean
  readonly isFlightControl: boolean
  readonly jsonRoot?: unknown
}

export interface GraphqlLiteralSpan {
  readonly argPath: string
  readonly name: string
  readonly start: number
  readonly end: number
  readonly value: SlotValue
  readonly valueKind: 'string' | 'number' | 'boolean' | 'null'
}

export type SlotTarget =
  | { readonly kind: 'path_segment'; readonly index: number }
  | { readonly kind: 'query_param'; readonly entryIndex: number }
  | { readonly kind: 'query_json'; readonly entryIndex: number; readonly jsonPath: readonly (string | number)[] }
  | { readonly kind: 'query_graphql_inline_arg'; readonly entryIndex: number; readonly spanIndex: number }
  | { readonly kind: 'body_json'; readonly jsonPath: readonly (string | number)[] }
  | { readonly kind: 'body_form'; readonly entryIndex: number }
  | { readonly kind: 'body_multipart_text'; readonly partIndex: number }
  | { readonly kind: 'body_multipart_json'; readonly partIndex: number; readonly jsonPath: readonly (string | number)[] }
  | { readonly kind: 'body_graphql_raw_arg'; readonly spanIndex: number }
  | { readonly kind: 'body_graphql_json_inline_arg'; readonly batchIndex: number | null; readonly spanIndex: number }
  | { readonly kind: 'header'; readonly headerKey: string }

export interface WireFramingState {
  readonly format: WireEnvelopeFormat
  readonly rawPath: string
  readonly pathOnly: string
  readonly pathSegments: readonly string[]
  readonly queryEntries: readonly RawKeyValueEntry[]
  readonly rawBody?: string
  readonly jsonRoot?: unknown
  readonly formEntries?: readonly RawKeyValueEntry[]
  readonly multipart?: {
    readonly boundary: string
    readonly eol: '\r\n' | '\n'
    readonly preamble: string
    readonly epilogue: string
    readonly parts: readonly MultipartPartFrame[]
  }
  readonly graphqlRaw?: {
    readonly document: string
    readonly spans: readonly GraphqlLiteralSpan[]
  }
  readonly graphqlJsonInlineSpans?: ReadonlyMap<number, readonly GraphqlLiteralSpan[]>
  readonly trpc?: {
    readonly isBatch: boolean
    readonly batchKind?: 'object' | 'array'
    readonly superjson: boolean
  }
  readonly jsonrpc?: {
    readonly isBatch: boolean
  }
  readonly allowHeaderNames?: ReadonlySet<string>
  readonly credentialHeaders?: ReadonlySet<string>
  /** Caller transport hint (`trpc` / `jsonrpc` / ...) carried across re-decodes. */
  readonly transport?: string
  readonly targets: ReadonlyMap<string, SlotTarget>
}

export interface SlotTree {
  readonly format: WireEnvelopeFormat
  readonly method: string
  readonly path: string
  readonly pathTemplate?: string
  readonly headers: Readonly<Record<string, string>>
  readonly root: SlotNode
  readonly nodes: ReadonlyMap<string, SlotNode>
  readonly leaves: readonly SlotNode[]
  readonly framing: WireFramingState
}

/** Slot-tree build index shared by every envelope builder (facade, GraphQL, framings). */
export interface BuildIndexCtx {
  readonly nodes: Map<string, SlotNode>
  readonly leaves: SlotNode[]
  readonly targets: Map<string, SlotTarget>
}

/** Framing state before slot targets are (re)indexed. */
export type FramingInput = Omit<WireFramingState, 'targets'>

const LEADING_METHOD_RE = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/.*)$/i
const ABSOLUTE_URL_PREFIX_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i

function headerCI(headers: Readonly<Record<string, string>> | undefined, name: string): string | undefined {
  const target = name.toLowerCase()
  return Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === target)?.[1]
}

function stripLeadingMethod(template: string): string {
  const t = template.trim()
  const m = LEADING_METHOD_RE.exec(t)
  return m ? m[1]!.trim() : (t || '/')
}

/** Raw `k=v&...` entries; values decode with WHATWG `+`-as-space while `rawKey`/`rawValue` stay verbatim. */
function parseRawKvList(raw: string, plusAsSpace: boolean): RawKeyValueEntry[] {
  if (!raw) return []
  return raw.split('&').map(part => {
    const eq = part.indexOf('=')
    const rawKey = eq >= 0 ? part.slice(0, eq) : part
    const rawValue = eq >= 0 ? part.slice(eq + 1) : ''
    const [key, value] = [decodeComponentSafe(rawKey, plusAsSpace), decodeComponentSafe(rawValue, plusAsSpace)]
    return { rawKey, key, rawValue, value }
  })
}

function detectFormat(input: WireEnvelopeInput, pathOnly: string, queryEntries: readonly RawKeyValueEntry[]): WireEnvelopeFormat {
  const ct = (headerCI(input.headers, 'content-type') ?? '').toLowerCase()
  const hasNextAction = Boolean(headerCI(input.headers, 'next-action')?.trim()) || input.transport === 'next-action'
  const isMultipart = ct.includes('multipart/form-data')
    || (!ct && Boolean(input.body?.trimStart().startsWith('--')) && multipartBoundaryOf(ct, input.body) !== null)

  if (hasNextAction) {
    return isMultipart ? 'next-flight-multipart' : 'next-flight-array'
  }

  const trpcFormat = detectTrpcFormat(input, pathOnly, queryEntries)
  if (trpcFormat) return trpcFormat

  if (isMultipart) return 'multipart'
  if (ct.includes('application/x-www-form-urlencoded')) return 'form-urlencoded'

  const parsedBody = parseJsonSafe(input.body)
  const graphqlFormat = detectGraphqlFormat(input, ct, parsedBody)
  if (graphqlFormat) return graphqlFormat

  const jsonrpcFormat = detectJsonRpcFormat(input, parsedBody)
  if (jsonrpcFormat) return jsonrpcFormat

  if (parsedBody.ok) return 'json'
  if (ct.includes('application/json') || ct.includes('+json')) return 'json'
  return 'empty'
}

function buildPathSlots(pathTemplate: string | undefined, framing: FramingInput, ctx: BuildIndexCtx): SlotNode | null {
  const segs = framing.pathSegments
  if (segs.length === 0) return null
  const tplSegs = pathTemplate ? (stripLeadingMethod(pathTemplate).split('?')[0] ?? '').split('/').filter(Boolean) : []
  const pathChildren = segs.map((seg, idx) => {
    const paramName = tplSegs.length === segs.length ? placeholderName(tplSegs[idx] ?? '') : undefined
    return registerLeaf(ctx, {
      path: `path.${idx}`,
      name: paramName ?? String(idx),
      location: 'path',
      kind: 'scalar',
      value: seg,
      mutable: true,
      meta: { pathSegmentIndex: idx, ...(paramName ? { paramName, isTemplateParam: true } : {}) },
    }, { kind: 'path_segment', index: idx })
  })
  return registerGroup(ctx, { path: 'path', name: 'path', location: 'path', kind: 'array', mutable: false, children: pathChildren })
}

function buildQueryEntryNode(
  entry: RawKeyValueEntry,
  idx: number,
  slotPath: string,
  isTrpcBatch: boolean,
  ctx: BuildIndexCtx,
): SlotNode {
  const toTarget = (jp: readonly (string | number)[]): SlotTarget => ({ kind: 'query_json', entryIndex: idx, jsonPath: jp })
  if (entry.jsonKind === 'trpc' && entry.jsonRoot !== undefined) {
    return buildTrpcPayloadNode(entry.jsonRoot, slotPath, entry.key, 'query', [], toTarget, ctx, isTrpcBatch)
  }
  if (entry.jsonKind === 'graphql_vars' && isPlainObj(entry.jsonRoot)) {
    return buildJsonSubtree(entry.jsonRoot, slotPath, entry.key, 'query', [], toTarget, ctx, { graphql: true, graphqlVariable: true })
  }
  if (entry.graphqlSpans && entry.graphqlSpans.length > 0) {
    return buildGraphqlQueryArgsNode(entry, entry.graphqlSpans, idx, slotPath, ctx)
  }
  return registerLeaf(ctx, {
    path: slotPath,
    name: entry.key,
    location: 'query',
    kind: 'scalar',
    value: entry.value,
    mutable: true,
  }, { kind: 'query_param', entryIndex: idx })
}

function buildQuerySlots(framing: FramingInput, ctx: BuildIndexCtx): SlotNode | null {
  if (framing.queryEntries.length === 0) return null
  const seenKeys = new Map<string, number>()
  const isTrpcBatch = Boolean(framing.trpc?.isBatch)
  const queryChildren = framing.queryEntries.map((entry, idx) =>
    buildQueryEntryNode(entry, idx, occurrenceSlotPath(seenKeys, 'query', entry.key), isTrpcBatch, ctx),
  )
  return registerGroup(ctx, { path: 'query', name: 'query', location: 'query', kind: 'object', mutable: false, children: queryChildren })
}

function buildFormBody(formEntries: readonly RawKeyValueEntry[], ctx: BuildIndexCtx): SlotNode {
  const seenKeys = new Map<string, number>()
  const formChildren = formEntries.map((entry, idx) =>
    registerLeaf(ctx, {
      path: occurrenceSlotPath(seenKeys, 'body', entry.key),
      name: entry.key,
      location: 'body',
      kind: 'scalar',
      value: entry.value,
      mutable: true,
      meta: { formUrlencoded: true },
    }, { kind: 'body_form', entryIndex: idx }),
  )
  return registerGroup(ctx, { path: 'body', name: 'body', location: 'body', kind: 'object', mutable: false, children: formChildren, meta: { formUrlencoded: true } })
}

function buildBodySlots(framing: FramingInput, ctx: BuildIndexCtx): SlotNode | null {
  const fmt = framing.format
  const jsonRoot = framing.jsonRoot
  const bodyJsonTarget = (jp: readonly (string | number)[]): SlotTarget => ({ kind: 'body_json', jsonPath: jp })
  if (fmt === 'json' && jsonRoot !== undefined) {
    return buildJsonSubtree(jsonRoot, 'body', 'body', 'body', [], bodyJsonTarget, ctx)
  }
  if (fmt === 'jsonrpc' && jsonRoot !== undefined) {
    return buildJsonRpcBody(jsonRoot, ctx)
  }
  if (fmt === 'next-flight-array' && jsonRoot !== undefined) {
    return buildJsonSubtree(jsonRoot, 'body', 'body', 'body', [], bodyJsonTarget, ctx, { nextFlight: true }, { markFlightSentinels: true })
  }
  if ((fmt === 'trpc-json' || fmt === 'trpc-superjson' || fmt === 'trpc-batch') && jsonRoot !== undefined) {
    return buildTrpcPayloadNode(jsonRoot, 'body', 'body', 'body', [], bodyJsonTarget, ctx, Boolean(framing.trpc?.isBatch))
  }
  if (fmt === 'graphql-json' && jsonRoot !== undefined) return buildGraphqlJsonBody(jsonRoot, framing.graphqlJsonInlineSpans, ctx)
  if (fmt === 'graphql-raw' && framing.graphqlRaw) return buildGraphqlRawBody(framing.graphqlRaw, ctx)
  if (fmt === 'form-urlencoded' && framing.formEntries) return buildFormBody(framing.formEntries, ctx)
  if ((fmt === 'multipart' || fmt === 'next-flight-multipart') && framing.multipart) {
    return buildMultipartBody(framing.multipart, fmt === 'next-flight-multipart', ctx)
  }
  return null
}

function buildTreeFromFraming(
  method: string,
  pathTemplate: string | undefined,
  headers: Readonly<Record<string, string>>,
  baseFraming: FramingInput,
): SlotTree {
  const ctx: BuildIndexCtx = { nodes: new Map(), leaves: [], targets: new Map() }
  // Order matters: path, query, body, then header slots (RFC/default immutable unless explicitly allowed).
  const rootChildren = [
    buildPathSlots(pathTemplate, baseFraming, ctx),
    buildQuerySlots(baseFraming, ctx),
    buildBodySlots(baseFraming, ctx),
    buildHeaderSlots(headers, baseFraming.allowHeaderNames, baseFraming.credentialHeaders, ctx),
  ].filter((n): n is SlotNode => n !== null)

  const root: SlotNode = { path: '', name: 'root', location: 'body', kind: 'object', mutable: false, children: rootChildren }
  const framing: WireFramingState = { ...baseFraming, targets: ctx.targets }

  return {
    format: baseFraming.format, method: method.toUpperCase(), path: baseFraming.rawPath,
    ...(pathTemplate !== undefined ? { pathTemplate } : {}),
    headers, root, nodes: ctx.nodes, leaves: ctx.leaves, framing,
  }
}

/** Format-specific body framing (and in-place query-entry annotations for GET tRPC / GraphQL). */
function decodeBodyFraming(
  format: WireEnvelopeFormat,
  method: string,
  headers: Readonly<Record<string, string>>,
  queryEntries: RawKeyValueEntry[],
  body: string | undefined,
): Partial<FramingInput> {
  // Physical bound: an oversized body stays opaque (no slots), never partially indexed.
  if (body !== undefined && body.length > MAX_SLOT_BODY_BYTES) return {}
  if (format === 'trpc-json' || format === 'trpc-superjson' || format === 'trpc-batch') {
    return decodeTrpcFraming(method, format, queryEntries, body)
  }
  if (format === 'graphql-json') return decodeGraphqlJsonFraming(method, queryEntries, body)
  if (format === 'graphql-raw') {
    const doc = body ?? ''
    const spans = scanGraphqlInlineLiteralSpans(doc, graphqlOperationNameOfEntries(queryEntries))
    return { graphqlRaw: { document: doc, spans } }
  }
  if (format === 'form-urlencoded') return { formEntries: parseRawKvList(body ?? '', true) }
  if (format === 'multipart' || format === 'next-flight-multipart') {
    const multipart = decodeMultipartFraming(headerCI(headers, 'content-type'), body, format === 'next-flight-multipart')
    return multipart !== undefined ? { multipart } : {}
  }
  if (format === 'jsonrpc') {
    const parsed = parseJsonSafe(body)
    if (parsed.ok) return { jsonRoot: parsed.value, jsonrpc: { isBatch: Array.isArray(parsed.value) } }
  }
  if (format === 'json' || format === 'next-flight-array') {
    const parsed = parseJsonSafe(body)
    if (parsed.ok) return { jsonRoot: parsed.value }
  }
  return {}
}

/**
 * Decode an HTTP wire request into a structured `SlotTree` preserving exact
 * media-type and protocol envelope framing (multipart boundaries, Next.js Flight, GraphQL,
 * tRPC SuperJSON/batch, form-urlencoded, JSON, path segments, and query parameters).
 */
export function decodeWireEnvelope(req: WireEnvelopeInput): SlotTree {
  const method = req.method.toUpperCase()
  const headers: Record<string, string> = req.headers ? { ...req.headers } : {}
  // An absolute URL contributes only its path + query: the origin is never a slot.
  const stripped = req.path.replace(ABSOLUTE_URL_PREFIX_RE, '')
  const rawPath = stripped === req.path || stripped.startsWith('/') ? stripped : `/${stripped}`
  const qIdx = rawPath.indexOf('?')
  const pathOnly = qIdx >= 0 ? rawPath.slice(0, qIdx) : rawPath
  const pathSegments = pathOnly.split('/').filter(Boolean).map(seg => decodeComponentSafe(seg))
  const queryEntries = parseRawKvList(qIdx >= 0 ? rawPath.slice(qIdx + 1) : '', true)
  const format = detectFormat(req, pathOnly, queryEntries)
  const bodyFraming = decodeBodyFraming(format, method, headers, queryEntries, req.body)
  const allowHeaderNames = normalizeHeaderNameSet(req.allowHeaderNames)
  const credentialHeaders = normalizeHeaderNameSet(req.credentialHeaders)
  return buildTreeFromFraming(method, req.pathTemplate, headers, {
    format, rawPath, pathOnly, pathSegments, queryEntries,
    ...(req.transport !== undefined ? { transport: req.transport } : {}),
    ...(req.body !== undefined ? { rawBody: req.body } : {}),
    ...(allowHeaderNames ? { allowHeaderNames } : {}),
    ...(credentialHeaders ? { credentialHeaders } : {}),
    ...bodyFraming,
  })
}

