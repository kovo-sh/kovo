/**
 * `SlotTree` codec — GraphQL envelopes: JSON (`{ query, variables }`, batched arrays, GET query
 * params) and raw `application/graphql` documents. Inline literal spans come from the ONE spec parser
 * (`core/graphql/lexer.ts`); this module owns the GraphQL slot-tree builders and byte-preserving literal patchers.
 *
 * Strictly non-kernel: imports only types from `./slot-codec.ts` and shared primitives from
 * `./slot-codec-framings.ts` (no runtime import cycle). Pure, synchronous, zero I/O.
 */
import type {
  BuildIndexCtx,
  FramingInput,
  GraphqlLiteralSpan,
  RawKeyValueEntry,
  SlotNode,
  SlotTarget,
  SlotValue,
  WireEnvelopeFormat,
  WireEnvelopeInput,
  WireFramingState,
} from './slot-codec.ts'
import { parseGraphqlExecutableDocument } from '../core/graphql/lexer.ts'
import {
  buildJsonSubtree,
  decodeComponentSafe,
  escapePathSegment,
  getJsonAtPath,
  isPlainObj,
  joinSlotPath,
  parseJsonSafe,
  patchQueryEntry,
  registerGroup,
  registerLeaf,
  setJsonAtPath,
} from './slot-codec-framings.ts'

const GQL_RAW_MEDIA_TYPE = 'application/graphql'
const GQL_JSON_MEDIA_TYPES: ReadonlySet<string> = new Set(['application/graphql+json', 'application/graphql-response+json'])
/** GraphQL-over-HTTP GET params are form-encoded (`+` = space). */
const GQL_FORM_DECODED_PARAMS: ReadonlySet<string> = new Set(['query', 'variables', 'operationName', 'extensions'])
/**
 * Inline argument literal spans (field + directive arguments, nested input objects / lists; never variable defaults or
 * `$var` refs) of the operation `operationName` selects. Invalid, over-budget, or ambiguous documents (multi-op without
 * `operationName`, unknown name) expose NO inline slots: the server would not execute them, so nothing is mutable.
 */
export function scanGraphqlInlineLiteralSpans(doc: string, operationName: string | null): GraphqlLiteralSpan[] {
  const parsed = parseGraphqlExecutableDocument(doc, operationName)
  if (!parsed.ok || parsed.selected.kind === 'ambiguous') return []
  const seenArgPaths = new Map<string, number>()
  return parsed.literalSpans.map(span => {
    const base = span.keyPath.map(escapePathSegment).join('.')
    const count = seenArgPaths.get(base) ?? 0
    seenArgPaths.set(base, count + 1)
    const argPath = count === 0 ? base : `${base}[${count}]`
    const { start, end, value, valueKind } = span
    return { argPath, name: span.keyPath[span.keyPath.length - 1] ?? 'arg', start, end, value, valueKind }
  })
}

/** True when `text` is a valid executable GraphQL document per the single spec parser; plain search strings never are. */
export function isGraphqlDocument(text: string): boolean {
  return parseGraphqlExecutableDocument(text, null).ok
}

const GQL_NUMERIC_TEXT_RE = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/

/** Numeric literal slots (`Int`/`Float`) keep a bare literal when the replacement text is a valid GraphQL number lexeme. */
function formatGraphqlLiteral(nextValue: SlotValue, originalKind: GraphqlLiteralSpan['valueKind']): string {
  if (typeof nextValue === 'string') {
    const text = nextValue.trim()
    if (originalKind === 'number' && GQL_NUMERIC_TEXT_RE.test(text)) return text
    return JSON.stringify(nextValue)
  }
  if (typeof nextValue === 'number') {
    // A bare `NaN` / `Infinity` would re-parse as an enum name; there is no GraphQL literal for them.
    if (!Number.isFinite(nextValue)) throw new Error(`slot-codec: non-finite number ${String(nextValue)} has no GraphQL literal form`)
    return originalKind === 'string' ? JSON.stringify(String(nextValue)) : String(nextValue)
  }
  if (typeof nextValue === 'boolean') return originalKind === 'string' ? JSON.stringify(String(nextValue)) : (nextValue ? 'true' : 'false')
  return 'null'
}

/** Splice a GraphQL literal over `span` inside `doc`, preserving every other byte of the document. */
function spliceGraphqlLiteral(doc: string, span: GraphqlLiteralSpan, nextValue: SlotValue): string {
  return doc.slice(0, span.start) + formatGraphqlLiteral(nextValue, span.valueKind) + doc.slice(span.end)
}

/** Envelope `operationName` as the protocol codec reads it: a trimmed non-empty string, else `null`. */
const envelopeOperationName = (value: unknown): string | null =>
  typeof value === 'string' && value.trim() ? value.trim() : null

/** `operationName` query parameter (GET envelopes and raw `application/graphql` documents). */
export function graphqlOperationNameOfEntries(queryEntries: readonly RawKeyValueEntry[]): string | null {
  return envelopeOperationName(queryEntries.find(e => e.key === 'operationName')?.value)
}

export function computeGraphqlJsonInlineSpans(jsonRoot: unknown): Map<number, readonly GraphqlLiteralSpan[]> {
  const map = new Map<number, readonly GraphqlLiteralSpan[]>()
  const items = Array.isArray(jsonRoot) ? jsonRoot : [jsonRoot]
  items.forEach((item, idx) => {
    if (!isPlainObj(item) || typeof item.query !== 'string') return
    const spans = scanGraphqlInlineLiteralSpans(item.query, envelopeOperationName(item.operationName))
    if (spans.length > 0) map.set(idx, spans)
  })
  return map
}

// ---------------------------------------------------------------------------
// Format detection + decode
// ---------------------------------------------------------------------------

/**
 * GraphQL format detection for non-tRPC, non-multipart, non-form requests; `null` when the
 * request is not GraphQL. `parsedBody` is the already-parsed JSON body probe.
 */
export function detectGraphqlFormat(
  input: WireEnvelopeInput,
  ct: string,
  parsedBody: { ok: true; value: unknown } | { ok: false },
): WireEnvelopeFormat | null {
  // Exact media type: `application/graphql+json` / `application/graphql-response+json` are JSON envelopes, not raw documents.
  const mediaType = ct.split(';')[0]!.trim()
  if (mediaType === GQL_RAW_MEDIA_TYPE) return 'graphql-raw'
  // Protocol hints only (decoded transport / GraphQL JSON media type): a URL path never makes a request GraphQL.
  if (input.transport === 'graphql' || GQL_JSON_MEDIA_TYPES.has(mediaType)) {
    if (input.body?.trim() && !parsedBody.ok && isGraphqlDocument(input.body)) return 'graphql-raw'
    return 'graphql-json'
  }
  // No hint: a JSON `{ query }` body only counts when `query` really is a GraphQL document (REST search bodies don't).
  if (parsedBody.ok && isGraphqlJsonEnvelopeBody(parsedBody.value)) return 'graphql-json'
  if (input.method.toUpperCase() === 'GET' && !input.body?.trim() && getParamsLookGraphql(input.path)) return 'graphql-json'
  return null
}

function isPersistedQueryExtensions(extensions: unknown): boolean {
  return isPlainObj(extensions) && isPlainObj(extensions.persistedQuery) && typeof extensions.persistedQuery.sha256Hash === 'string'
}

function isGraphqlEnvelope(item: unknown): boolean {
  if (!isPlainObj(item)) return false
  if (typeof item.query === 'string') return isGraphqlDocument(item.query)
  return item.query === undefined && isPersistedQueryExtensions(item.extensions)
}

function isGraphqlJsonEnvelopeBody(value: unknown): boolean {
  if (Array.isArray(value)) return value.length > 0 && isGraphqlEnvelope(value[0])
  return isGraphqlEnvelope(value)
}

/** GET `?query=<document>` or `?extensions=<persisted query>` (form-decoded) without an endpoint hint. */
function getParamsLookGraphql(path: string): boolean {
  const qIdx = path.indexOf('?')
  if (qIdx < 0) return false
  const params = new URLSearchParams(path.slice(qIdx + 1))
  const query = params.get('query')
  if (query !== null) return isGraphqlDocument(query)
  const extensions = parseJsonSafe(params.get('extensions') ?? undefined)
  return extensions.ok && isPersistedQueryExtensions(extensions.value)
}

/**
 * Decode `graphql-json` framing: JSON body envelope(s) plus, for GET, the `variables` JSON and
 * `query` document query entries (annotated in place on `queryEntries`).
 */
export function decodeGraphqlJsonFraming(
  method: string,
  queryEntries: RawKeyValueEntry[],
  body: string | undefined,
): { jsonRoot?: unknown; graphqlJsonInlineSpans?: Map<number, readonly GraphqlLiteralSpan[]> } {
  const out: { jsonRoot?: unknown; graphqlJsonInlineSpans?: Map<number, readonly GraphqlLiteralSpan[]> } = {}
  const parsed = parseJsonSafe(body)
  if (parsed.ok) {
    out.jsonRoot = parsed.value
    out.graphqlJsonInlineSpans = computeGraphqlJsonInlineSpans(parsed.value)
  }
  if (method !== 'GET') return out
  queryEntries.forEach((entry, idx) => {
    if (GQL_FORM_DECODED_PARAMS.has(entry.key) && entry.rawValue.includes('+')) {
      queryEntries[idx] = { ...entry, value: decodeComponentSafe(entry.rawValue, true) }
    }
  })
  const varIdx = queryEntries.findIndex(e => e.key === 'variables')
  if (varIdx >= 0) {
    const parsedVars = parseJsonSafe(queryEntries[varIdx]!.value)
    if (parsedVars.ok && isPlainObj(parsedVars.value)) {
      queryEntries[varIdx] = { ...queryEntries[varIdx]!, jsonRoot: parsedVars.value, jsonKind: 'graphql_vars' }
    }
  }
  const qParamIdx = queryEntries.findIndex(e => e.key === 'query')
  if (qParamIdx >= 0 && queryEntries[qParamIdx]!.value.trim()) {
    const spans = scanGraphqlInlineLiteralSpans(queryEntries[qParamIdx]!.value, graphqlOperationNameOfEntries(queryEntries))
    if (spans.length > 0) {
      queryEntries[qParamIdx] = { ...queryEntries[qParamIdx]!, graphqlQueryText: queryEntries[qParamIdx]!.value, graphqlSpans: spans }
    }
  }
  return out
}

// ---------------------------------------------------------------------------
// Slot-tree builders
// ---------------------------------------------------------------------------

function buildGraphqlOpNode(
  env: Record<string, unknown>,
  slotPath: string,
  name: string,
  jsonPath: readonly (string | number)[],
  batchIndex: number | null,
  inlineSpans: readonly GraphqlLiteralSpan[],
  ctx: BuildIndexCtx,
): SlotNode {
  const children: SlotNode[] = []
  const baseMeta: Record<string, unknown> = {
    graphql: true,
    ...(batchIndex !== null ? { batchIndex } : {}),
  }
  if (isPlainObj(env.variables)) {
    children.push(
      buildJsonSubtree(
        env.variables,
        joinSlotPath(slotPath, 'variables'),
        'variables',
        'body',
        [...jsonPath, 'variables'],
        jp => ({ kind: 'body_json', jsonPath: jp }),
        ctx,
        { ...baseMeta, graphqlVariable: true },
      ),
    )
  }
  if (inlineSpans.length > 0) {
    const argMeta = { ...baseMeta, graphqlInlineArg: true }
    const argChildren = inlineSpans.map((sp, spanIdx) =>
      registerLeaf(ctx, {
        path: `${slotPath}.query.arg.${sp.argPath}`,
        name: sp.name,
        location: 'body',
        kind: 'scalar',
        value: sp.value,
        mutable: true,
        meta: { ...argMeta },
      }, { kind: 'body_graphql_json_inline_arg', batchIndex, spanIndex: spanIdx }),
    )
    children.push(registerGroup(ctx, {
      path: `${slotPath}.query.arg`,
      name: 'arg',
      location: 'body',
      kind: 'object',
      mutable: false,
      children: argChildren,
      meta: argMeta,
    }))
  }
  const node: SlotNode = {
    path: slotPath,
    name,
    location: 'body',
    kind: 'object',
    mutable: false,
    children,
    meta: baseMeta,
  }
  ctx.nodes.set(slotPath, node)
  ctx.targets.set(slotPath, { kind: 'body_json', jsonPath })
  return node
}

export function buildGraphqlJsonBody(
  jsonRoot: unknown,
  spansMap: FramingInput['graphqlJsonInlineSpans'],
  ctx: BuildIndexCtx,
): SlotNode | null {
  if (Array.isArray(jsonRoot)) {
    const children: SlotNode[] = []
    jsonRoot.forEach((item, idx) => {
      if (isPlainObj(item)) {
        children.push(buildGraphqlOpNode(item, joinSlotPath('body', idx), String(idx), [idx], idx, spansMap?.get(idx) ?? [], ctx))
      }
    })
    const bodyNode = registerGroup(ctx, { path: 'body', name: 'body', location: 'body', kind: 'array', mutable: false, children, meta: { graphql: true, batch: true } })
    ctx.targets.set('body', { kind: 'body_json', jsonPath: [] })
    return bodyNode
  }
  if (isPlainObj(jsonRoot)) {
    return buildGraphqlOpNode(jsonRoot, 'body', 'body', [], null, spansMap?.get(0) ?? [], ctx)
  }
  return null
}

export function buildGraphqlRawBody(graphqlRaw: NonNullable<FramingInput['graphqlRaw']>, ctx: BuildIndexCtx): SlotNode {
  const argChildren = graphqlRaw.spans.map((sp, spanIdx) =>
    registerLeaf(ctx, {
      path: `body.args.${sp.argPath}`,
      name: sp.name,
      location: 'body',
      kind: 'scalar',
      value: sp.value,
      mutable: true,
      meta: { graphql: true, graphqlRaw: true, graphqlInlineArg: true },
    }, { kind: 'body_graphql_raw_arg', spanIndex: spanIdx }),
  )
  const meta = { graphql: true, graphqlRaw: true }
  const group = { location: 'body', kind: 'object', mutable: false } as const
  const argsNode = registerGroup(ctx, { ...group, path: 'body.args', name: 'args', children: argChildren, meta })
  return registerGroup(ctx, { ...group, path: 'body', name: 'body', children: [argsNode], meta: { ...meta } })
}

/** GET `?query=` document entry: one mutable slot per inline argument literal. */
export function buildGraphqlQueryArgsNode(
  entry: RawKeyValueEntry,
  spans: readonly GraphqlLiteralSpan[],
  entryIndex: number,
  slotPath: string,
  ctx: BuildIndexCtx,
): SlotNode {
  const argChildren = spans.map((sp, spanIdx) =>
    registerLeaf(ctx, {
      path: `${slotPath}.arg.${sp.argPath}`,
      name: sp.name,
      location: 'query',
      kind: 'scalar',
      value: sp.value,
      mutable: true,
      meta: { graphql: true, graphqlInlineArg: true },
    }, { kind: 'query_graphql_inline_arg', entryIndex, spanIndex: spanIdx }),
  )
  const meta = { graphql: true }
  const name = entry.key
  return registerGroup(ctx, { path: slotPath, name, location: 'query', kind: 'object', mutable: false, children: argChildren, meta })
}

// ---------------------------------------------------------------------------
// Patchers
// ---------------------------------------------------------------------------

function patchGraphqlJsonInlineArg(
  f: WireFramingState,
  target: Extract<SlotTarget, { kind: 'body_graphql_json_inline_arg' }>,
  slotPath: string,
  nextValue: SlotValue,
): FramingInput {
  const span = f.graphqlJsonInlineSpans?.get(target.batchIndex ?? 0)?.[target.spanIndex]
  if (!span) throw new Error(`slot-codec: missing GraphQL JSON inline arg span for "${slotPath}"`)
  const queryPath: readonly (string | number)[] = target.batchIndex !== null ? [target.batchIndex, 'query'] : ['query']
  const curQuery = getJsonAtPath(f.jsonRoot, queryPath)
  if (typeof curQuery !== 'string') throw new Error(`slot-codec: GraphQL envelope query is not a string at "${slotPath}"`)
  const nextJson = setJsonAtPath(f.jsonRoot, queryPath, spliceGraphqlLiteral(curQuery, span, nextValue))
  return { ...f, jsonRoot: nextJson, graphqlJsonInlineSpans: computeGraphqlJsonInlineSpans(nextJson), bodyDirty: true }
}

/**
 * Patch a GraphQL inline-literal slot (GET `?query=` arg, raw document arg, or JSON-envelope
 * `query` arg) byte-preservingly; `null` for non-GraphQL-literal targets.
 */
export function patchGraphqlFraming(f: WireFramingState, target: SlotTarget, slotPath: string, nextValue: SlotValue): FramingInput | null {
  if (target.kind === 'query_graphql_inline_arg') {
    const orig = f.queryEntries[target.entryIndex]
    const span = orig?.graphqlSpans?.[target.spanIndex]
    if (!orig || !span || orig.graphqlQueryText === undefined) {
      throw new Error(`slot-codec: missing GraphQL query inline arg at "${slotPath}"`)
    }
    const nextDoc = spliceGraphqlLiteral(orig.graphqlQueryText, span, nextValue)
    const nextSpans = scanGraphqlInlineLiteralSpans(nextDoc, graphqlOperationNameOfEntries(f.queryEntries))
    // Keep the request's form style: a `+`-encoded document re-encodes spaces as `+` (never a literal `%2B`).
    const encoded = encodeURIComponent(nextDoc)
    const rawValue = orig.rawValue.includes('+') ? encoded.replace(/%20/g, '+') : encoded
    return patchQueryEntry(f, target.entryIndex, e => ({
      ...e, graphqlQueryText: nextDoc, graphqlSpans: nextSpans, value: nextDoc, rawValue,
    }))
  }
  if (target.kind === 'body_graphql_raw_arg') {
    const raw = f.graphqlRaw
    const span = raw?.spans[target.spanIndex]
    if (!raw || !span) throw new Error(`slot-codec: missing GraphQL raw arg span for "${slotPath}"`)
    const nextDoc = spliceGraphqlLiteral(raw.document, span, nextValue)
    const spans = scanGraphqlInlineLiteralSpans(nextDoc, graphqlOperationNameOfEntries(f.queryEntries))
    return { ...f, graphqlRaw: { document: nextDoc, spans }, bodyDirty: true }
  }
  if (target.kind === 'body_graphql_json_inline_arg') return patchGraphqlJsonInlineArg(f, target, slotPath, nextValue)
  return null
}
