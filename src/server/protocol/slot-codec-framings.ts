/**
 * `SlotTree` codec — shared JSON-tree primitives plus multipart/form-data, Next.js Flight, and
 * tRPC (SuperJSON / batch) envelope framing (decode, slot-tree build, patch, serialize).
 *
 * Strictly non-kernel and a leaf of the slot-codec module group: imports only types from
 * `./slot-codec.ts` (no runtime import cycle). Pure, synchronous, zero I/O, static regex literals only.
 */
import type { BuildIndexCtx, FramingInput, MultipartPartFrame, RawKeyValueEntry, SlotLocation, SlotNode } from './slot-codec.ts'
import type { SlotTarget, SlotTree, SlotValue, WireEnvelopeFormat, WireEnvelopeInput, WireFramingState } from './slot-codec.ts'
import { decodeMultipartEnvelope, type MultipartPart } from './codecs/rest.ts'
import { trpcProceduresOf } from './codecs/trpc.ts'
import { CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import { HOP_BY_HOP_HEADERS } from '../core/http/hop-by-hop.ts'
import { PROTOCOL_FRAMING_HEADERS } from './operation-ir.ts'

/** Percent-decode one URI/form component; malformed escapes keep the raw text (never throws). */
export function decodeComponentSafe(raw: string, plusAsSpace = false): string {
  try { return decodeURIComponent(plusAsSpace ? raw.replaceAll('+', ' ') : raw) } catch { return raw }
}

const isDigit = (ch: string): boolean => ch >= '0' && ch <= '9'
const isLetter = (ch: string): boolean => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
const isLineTerminator = (ch: string): boolean => ch === '\n' || ch === '\r' || ch === '\u2028' || ch === '\u2029'
const leadingDigits = (v: string): number => {
  let i = 0
  while (i < v.length && isDigit(v[i]!)) i += 1
  return i
}
/** A non-empty ASCII digit string (array index / numeric batch key). */
const isDigitString = (v: string): boolean => v.length > 0 && leadingDigits(v) === v.length
/** A JSON integer lexeme (`-?\d+`). */
const isIntLexeme = (v: string): boolean => isDigitString(v.startsWith('-') ? v.slice(1) : v)
/** Holds a run of >= 16 ASCII digits (a candidate unsafe 64-bit integer lexeme). */
function hasLongDigitRun(v: string): boolean {
  let run = 0
  for (let i = 0; i < v.length; i += 1) {
    run = isDigit(v[i]!) ? run + 1 : 0
    if (run >= 16) return true
  }
  return false
}
/** Undo slot-path backslash escapes (`\.` -> `.`, `\\` -> `\`); a backslash before a line terminator stays literal. */
function unescapeBackslashes(v: string): string {
  let out = ''
  for (let i = 0; i < v.length; i += 1) {
    if (v[i] === '\\' && i + 1 < v.length && !isLineTerminator(v[i + 1]!)) i += 1
    out += v[i]
  }
  return out
}

/** React Flight signed-number sentinels that the identifier / hex reference forms below do not cover. */
const FLIGHT_SIGNED_SENTINELS: Readonly<Record<string, true>> = { '-Infinity': true, '-0': true }
const isFlightRefChar = (ch: string): boolean => isLetter(ch) || isDigit(ch) || ch === '_' || ch === ':' || ch === '-'
const isLowerHexChar = (ch: string): boolean => isDigit(ch) || (ch >= 'a' && ch <= 'f')
/**
 * React Flight `$`-sentinel: `$-Infinity`, `$-0`, a lowercase-hex row reference (`$1f`), or a tagged reference / named
 * sentinel (`$undefined`, `$Infinity`, `$NaN`, `$@1`, `$K2:x`).
 */
function isFlightSentinel(raw: string): boolean {
  if (!raw.startsWith('$')) return false
  const ref = raw.slice(1)
  if (Object.hasOwn(FLIGHT_SIGNED_SENTINELS, ref)) return true
  if (ref.length > 0 && [...ref].every(isLowerHexChar)) return true
  return ref.length > 0 && (isLetter(ref[0]!) || ref[0] === '@') && [...ref.slice(1)].every(isFlightRefChar)
}
const FLIGHT_ACTION_MARKER = '$ACTION_'
/** Next server-action control part: `$ACTION_*` at the start of the name or after a `_`. */
const isFlightControlPartName = (name: string): boolean =>
  name.startsWith(FLIGHT_ACTION_MARKER) || name.includes(`_${FLIGHT_ACTION_MARKER}`)
/** `<digits>_<single-line field>` Flight form prefix (`1_title` -> `1_` + `title`); `null` otherwise. */
function flightFormPrefix(name: string): { readonly prefix: string; readonly field: string } | null {
  const digits = leadingDigits(name)
  const field = name.slice(digits + 1)
  if (digits === 0 || name[digits] !== '_' || field === '' || [...field].some(isLineTerminator)) return null
  return { prefix: name.slice(0, digits + 1), field }
}
/** SuperJSON meta path keys split on unescaped dots (`a.b\.c` -> `a`, `b\.c`). */
function splitUnescapedDots(key: string): string[] {
  const out: string[] = []
  let start = 0
  for (let i = 0; i < key.length; i += 1) {
    if (key[i] !== '.' || (i > 0 && key[i - 1] === '\\')) continue
    out.push(key.slice(start, i))
    start = i + 1
  }
  out.push(key.slice(start))
  return out
}
const MAX_JSONRPC_METHOD_LENGTH = 128
const isJsonRpcMethodChar = (ch: string): boolean =>
  isLetter(ch) || isDigit(ch) || ch === '_' || ch === '.' || ch === ':' || ch === '/' || ch === '-'
/** JSON-RPC method name: identifier start, then `[\w.:/-]`, at most 128 characters. */
const isJsonRpcMethodName = (v: string): boolean =>
  v.length >= 1 &&
  v.length <= MAX_JSONRPC_METHOD_LENGTH &&
  (isLetter(v[0]!) || v[0] === '_') &&
  [...v.slice(1)].every(isJsonRpcMethodChar)
/** JSON-RPC 2.0 envelope members (never entity slots). */
const JSONRPC_CONTROL_KEYS: Readonly<Record<string, true>> = { jsonrpc: true, method: true, id: true }
/** GraphQL-over-HTTP envelope members (never entity slots). */
const GQL_CONTROL_KEYS: Readonly<Record<string, true>> = { query: true, operationName: true, extensions: true }
/** Exact RFC / HTTP framing and negotiation headers that are never entity slots. */
const RFC_FRAMING_HEADERS: Readonly<Record<string, true>> = {
  'set-cookie': true,
  'www-authenticate': true,
  'content-type': true,
  origin: true,
  referer: true,
  accept: true,
  'accept-language': true,
  'user-agent': true,
  'cache-control': true,
  pragma: true,
}
/**
 * Headers that are always immutable protocol controls: the authoritative `CREDENTIAL_HEADERS` vocabulary (a credential
 * is never an entity slot, even when the caller passes no `credentialHeaders`), the canonical transport-managed
 * `HOP_BY_HOP_HEADERS`, the Operation IR's `PROTOCOL_FRAMING_HEADERS`, plus exact RFC / HTTP framing.
 */
const RFC_IMMUTABLE_HEADERS: ReadonlySet<string> = new Set([
  ...CREDENTIAL_HEADERS, ...HOP_BY_HOP_HEADERS, ...Object.keys(RFC_FRAMING_HEADERS), ...PROTOCOL_FRAMING_HEADERS,
])
export const MAX_JSON_DEPTH = 16
/** Physical byte bound on any body / JSON text decoded into a `SlotTree` (larger bodies stay opaque, unpatchable). */
export const MAX_SLOT_BODY_BYTES = 1_048_576
// kovo-cap: physical:SLOT_TREE_OOM_GUARD — JSON leaves indexed per SlotTree; the tail is marked `truncated`, never dropped.
const MAX_SLOT_LEAVES = 20_000
const RAW_JSON = JSON as unknown as { rawJSON?: (text: string) => unknown; isRawJSON?: (v: unknown) => boolean }
const hasOwn = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k)

type JsonPath = readonly (string | number)[]

// ---------------------------------------------------------------------------
// Shared JSON-tree primitives (used by the facade, GraphQL, and framing modules)
// ---------------------------------------------------------------------------

export function isPlainObj(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v)) && !isRawJsonLexeme(v)
}

/** A lossless unsafe-integer lexeme (`JSON.rawJSON`) standing in for a rounded `> 2^53` number. */
export function isRawJsonLexeme(v: unknown): boolean {
  return Boolean(v && typeof v === 'object' && RAW_JSON.isRawJSON?.(v))
}

/** Own-property write that never turns a wire `__proto__` key into a prototype mutation. */
function defineOwn(target: Record<string, unknown>, key: string, value: unknown): void {
  Object.defineProperty(target, key, { value, enumerable: true, writable: true, configurable: true })
}

function isSuperJsonEnvelope(v: unknown): v is { json: unknown; meta?: unknown } {
  return isPlainObj(v) && 'json' in v && Object.keys(v).every(k => k === 'json' || k === 'meta')
}

function isNumericBatchObj(v: unknown): v is Record<string, unknown> {
  if (!isPlainObj(v)) return false
  const keys = Object.keys(v)
  return keys.length > 0 && keys.every(isDigitString)
}

export function parseJsonSafe(raw: string | undefined): { ok: true; value: unknown } | { ok: false } {
  if (raw === undefined) return { ok: false }
  const t = raw.trim()
  if (!t || t.length > MAX_SLOT_BODY_BYTES) return { ok: false }
  // Unsafe 64-bit integers (snowflakes) keep their exact source lexeme so re-serialization never rounds them.
  const keepLexeme = (_k: string, v: unknown, ctx?: { source?: string }): unknown =>
    typeof v === 'number' && !Number.isSafeInteger(v) && ctx?.source && isIntLexeme(ctx.source) && RAW_JSON.rawJSON
      ? RAW_JSON.rawJSON(ctx.source)
      : v
  try {
    return { ok: true, value: hasLongDigitRun(t) ? JSON.parse(t, keepLexeme) : JSON.parse(t) }
  } catch {
    return { ok: false }
  }
}

export function escapePathSegment(seg: string): string {
  return seg.replaceAll('\\', '\\\\').replaceAll('.', '\\.')
}

export function joinSlotPath(parent: string, segment: string | number): string {
  const s = typeof segment === 'number' ? String(segment) : escapePathSegment(segment)
  return parent ? `${parent}.${s}` : s
}

const isScalar = (v: unknown): v is SlotValue => v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean'

/** Leaf write value: an integer patched over an unsafe-integer lexeme stays a lossless JSON number. */
function leafWriteValue(prev: unknown, next: unknown): unknown {
  if (!isRawJsonLexeme(prev) || !RAW_JSON.rawJSON) return next
  const text = typeof next === 'number' && Number.isInteger(next) ? String(next) : typeof next === 'string' ? next.trim() : ''
  return isIntLexeme(text) ? RAW_JSON.rawJSON(text) : next
}

function setJsonValue(root: unknown, jsonPath: JsonPath, nextValue: unknown): unknown {
  if (jsonPath.length === 0) return leafWriteValue(root, nextValue)
  const [head, ...rest] = jsonPath
  if (Array.isArray(root)) {
    const idx = typeof head === 'number' ? head : Number(head)
    if (!Number.isInteger(idx) || idx < 0 || idx >= root.length) {
      throw new Error(`slot-codec: array index out of bounds at "${String(head)}"`)
    }
    const copy = [...root]
    copy[idx] = setJsonValue(copy[idx], rest, nextValue)
    return copy
  }
  if (isPlainObj(root)) {
    const key = String(head)
    if (rest.length > 0 && !hasOwn(root, key)) {
      throw new Error(`slot-codec: missing intermediate object key "${key}"`)
    }
    // Own-property copies: a sibling `__proto__` key is kept verbatim and no prototype is ever mutated.
    const copy: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(root)) defineOwn(copy, k, k === key ? setJsonValue(v, rest, nextValue) : v)
    if (!hasOwn(root, key)) defineOwn(copy, key, setJsonValue(undefined, rest, nextValue))
    return copy
  }
  throw new Error(`slot-codec: cannot traverse non-container at "${String(head)}"`)
}

export function setJsonAtPath(root: unknown, jsonPath: JsonPath, nextValue: SlotValue): unknown {
  return setJsonValue(root, jsonPath, nextValue)
}

/** Deep, own-property clone of a parsed JSON tree (lexemes are frozen and shared). */
function cloneJsonTree(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(cloneJsonTree)
  if (!isPlainObj(v)) return v
  const out: Record<string, unknown> = {}
  for (const [k, c] of Object.entries(v)) defineOwn(out, k, cloneJsonTree(c))
  return out
}

// SuperJSON `meta` hygiene: escaped dotted path keys (`a.b\.c` -> ['a', 'b.c']), prefix tests, pruned trees.
const sjPath = (key: string): string[] => splitUnescapedDots(key).map(unescapeBackslashes)
const isPathPrefix = (p: readonly string[], q: readonly string[]): boolean => p.length <= q.length && p.every((s, i) => s === q[i])

/** Drop `values` annotations on (or below) the patched leaf at `rest`; ancestor annotations (`map` / `set`) stay. */
function pruneSjValues(node: unknown, rest: readonly string[]): unknown {
  if (rest.length === 0) return undefined
  if (Array.isArray(node)) {
    const kids = isPlainObj(node[1]) ? pruneSjValues(node[1], rest) : undefined
    return kids === undefined ? [node[0]] : [node[0], kids]
  }
  if (!isPlainObj(node)) return node
  const out: Record<string, unknown> = {}
  for (const [k, child] of Object.entries(node)) {
    const segs = sjPath(k)
    const kept = isPathPrefix(segs, rest) ? pruneSjValues(child, rest.slice(segs.length)) : isPathPrefix(rest, segs) ? undefined : child
    if (kept !== undefined) defineOwn(out, k, kept)
  }
  return Object.keys(out).length > 0 ? out : undefined
}

/**
 * SuperJSON `meta` minus every `values` annotation (`Date` / `bigint` / `undefined` ...) and every
 * `referentialEqualities` group touching the patched `json` leaf, so the server neither rejects the patched
 * value (`Invalid Date` / `BigInt` 500) nor overwrites it with a referenced sibling.
 */
function pruneSuperJsonMeta(meta: Record<string, unknown>, rel: JsonPath): Record<string, unknown> {
  const path = rel.map(String), out = cloneJsonTree(meta) as Record<string, unknown>
  const refs = Array.isArray(out.referentialEqualities) ? out.referentialEqualities[1] : out.referentialEqualities
  const keptRefs: Record<string, unknown> = {}
  for (const [k, m] of isPlainObj(refs) ? Object.entries(refs) : []) {
    const live = Array.isArray(m) && !isPathPrefix(sjPath(k), path)
    const members = live ? m.filter(x => typeof x !== 'string' || !isPathPrefix(sjPath(x), path)) : []
    if (members.length > 0) defineOwn(keptRefs, k, members)
  }
  const next = { values: pruneSjValues(out.values, path), referentialEqualities: Object.keys(keptRefs).length > 0 ? keptRefs : undefined }
  for (const [k, v] of Object.entries(next)) {
    if (hasOwn(out, k) && v === undefined) delete out[k]
    else if (hasOwn(out, k)) defineOwn(out, k, v)
  }
  return out
}

/** How a JSON slot write is framed: Flight `$` escaping, SuperJSON `meta` hygiene. */
export interface JsonSlotWriteMode {
  readonly flight?: boolean
  readonly superjson?: boolean
}

/**
 * Write one JSON leaf honoring its envelope: Flight model strings starting with `$` are escaped `$$` (never
 * read back as a reference), and a patched SuperJSON `json` leaf drops its conflicting `meta` annotations.
 */
export function writeJsonSlot(root: unknown, jsonPath: JsonPath, value: SlotValue, mode: JsonSlotWriteMode = {}): unknown {
  const v = mode.flight && typeof value === 'string' && value.startsWith('$') ? `$${value}` : value
  let next = setJsonValue(root, jsonPath, v)
  for (let i = 0; mode.superjson && i < jsonPath.length; i += 1) {
    const env = jsonPath[i] === 'json' ? getJsonAtPath(next, jsonPath.slice(0, i)) : undefined
    if (!isSuperJsonEnvelope(env)) continue
    if (isPlainObj(env.meta)) {
      const meta = pruneSuperJsonMeta(env.meta, jsonPath.slice(i + 1))
      next = setJsonValue(next, [...jsonPath.slice(0, i), 'meta'], meta)
    }
    break
  }
  return next
}

export function getJsonAtPath(root: unknown, jsonPath: JsonPath): unknown {
  let cur: unknown = root
  for (const seg of jsonPath) {
    if (Array.isArray(cur)) {
      const idx = typeof seg === 'number' ? seg : Number(seg)
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return undefined
      cur = cur[idx]
    } else if (isPlainObj(cur)) {
      const key = String(seg)
      if (!hasOwn(cur, key)) return undefined
      cur = cur[key]
    } else {
      return undefined
    }
  }
  return cur
}

export function registerLeaf(ctx: BuildIndexCtx, node: SlotNode, target: SlotTarget): SlotNode {
  ctx.nodes.set(node.path, node)
  ctx.targets.set(node.path, target)
  ctx.leaves.push(node)
  return node
}

export function registerGroup(ctx: BuildIndexCtx, node: SlotNode): SlotNode {
  ctx.nodes.set(node.path, node)
  return node
}

/**
 * Slot path for a repeated key: first occurrence is `parent.key`, later ones `parent.key[n]`; a suffix already
 * taken (e.g. by a literal `a[1]` key) is skipped, so every entry owns a unique slot path.
 */
export function occurrenceSlotPath(seen: Map<string, number>, parent: string, key: string): string {
  const used = (p: string): boolean => seen.has(`\u0000${p}`)
  let n = seen.get(key) ?? 0
  seen.set(key, n + 1)
  const basePath = joinSlotPath(parent, key)
  let path = basePath
  if (n > 0 || used(basePath)) {
    for (n = Math.max(n, 1); used(`${basePath}[${n}]`); n += 1);
    path = `${basePath}[${n}]`
  }
  seen.set(`\u0000${path}`, 1)
  return path
}

/** Immutably rewrite one query entry (marking it dirty and `key=value` framed). */
export function patchQueryEntry(f: WireFramingState, entryIndex: number, fn: (e: RawKeyValueEntry) => RawKeyValueEntry): FramingInput {
  const queryEntries = f.queryEntries.map((e, i) => (i === entryIndex ? { ...fn(e), hasEquals: true, dirty: true } : e))
  return { ...f, queryEntries, queryDirty: true }
}

export function buildJsonSubtree(
  value: unknown, slotPath: string, name: string, location: SlotLocation, jsonPath: JsonPath,
  makeTarget: (jp: JsonPath) => SlotTarget, ctx: BuildIndexCtx, extraMeta?: Readonly<Record<string, unknown>>,
  opts?: { readonly skipKeys?: ReadonlySet<string>; readonly markFlightSentinels?: boolean; readonly depth?: number },
): SlotNode {
  const depth = opts?.depth ?? 0
  const container = Array.isArray(value) || isPlainObj(value)
  if (ctx.leaves.length >= MAX_SLOT_LEAVES || (container && depth >= MAX_JSON_DEPTH)) {
    // Over-deep / over-budget subtrees are immutable `truncated` markers, never a mutable "[object Object]" leaf.
    const kind = Array.isArray(value) ? 'array' : container ? 'object' : 'scalar'
    const meta = { ...(extraMeta ?? {}), truncated: true }
    return registerGroup(ctx, { path: slotPath, name, location, kind, ...(isScalar(value) ? { value } : {}), mutable: false, meta })
  }
  if (!container) {
    const lexeme = isRawJsonLexeme(value)
    const raw = lexeme ? (value as { rawJSON: string }).rawJSON : isScalar(value) ? value : String(value)
    const flight = Boolean(opts?.markFlightSentinels && typeof raw === 'string')
    const flightSentinel = flight && isFlightSentinel(raw as string)
    // React Flight escapes a literal leading `$` as `$$`: the slot exposes the logical string.
    const flightEscaped = flight && (raw as string).startsWith('$$')
    const meta = extraMeta || flightSentinel || flightEscaped || lexeme
      ? { ...(extraMeta ?? {}), ...(flightSentinel ? { flightSentinel: true } : {}), ...(flightEscaped ? { flightEscaped: true } : {}),
          ...(lexeme ? { unsafeInteger: true } : {}) }
      : undefined
    const v = flightEscaped ? (raw as string).slice(1) : raw
    const leaf: SlotNode = { path: slotPath, name, location, kind: 'scalar', value: v, mutable: true, ...(meta ? { meta } : {}) }
    return registerLeaf(ctx, leaf, makeTarget(jsonPath))
  }

  const childOpts = { ...opts, depth: depth + 1 }
  const isArr = Array.isArray(value)
  const entries: [string | number, unknown][] = isArr
    ? Array.from(value, (v, i): [number, unknown] => [i, v])
    : Object.entries(value as Record<string, unknown>).filter(([k]) => !opts?.skipKeys?.has(k))
  const children = entries.map(([k, v]) =>
    buildJsonSubtree(v, joinSlotPath(slotPath, k), String(k), location, [...jsonPath, k], makeTarget, ctx, extraMeta, childOpts),
  )
  const kind = isArr ? 'array' : 'object'
  const node: SlotNode = { path: slotPath, name, location, kind, mutable: false, children, ...(extraMeta ? { meta: extraMeta } : {}) }
  ctx.targets.set(slotPath, makeTarget(jsonPath))
  return registerGroup(ctx, node)
}

// ---------------------------------------------------------------------------
// multipart/form-data + Next.js Flight multipart
// ---------------------------------------------------------------------------

function framePart(part: MultipartPart, partIndex: number, isNextFlight: boolean): MultipartPartFrame {
  const partName = part.name ?? `part_${partIndex}`
  const isFile = part.filename !== undefined
  const isFlightControl = isNextFlight && isFlightControlPartName(partName)
  let jsonRoot: unknown
  if (!isFile && !isFlightControl) {
    const ctJson = Boolean(part.partContentType && part.partContentType.toLowerCase().includes('json'))
    const trimmed = part.rawBody.trim()
    const flightNumericJson = isNextFlight && isDigitString(partName) && (trimmed.startsWith('[') || trimmed.startsWith('{'))
    if (ctJson || flightNumericJson) {
      const parsed = parseJsonSafe(part.rawBody)
      if (parsed.ok && (isPlainObj(parsed.value) || Array.isArray(parsed.value))) jsonRoot = parsed.value
    }
  }
  return {
    rawHeaders: part.rawHeaders, headerSeparator: part.headerSeparator, name: partName,
    ...(part.filename !== undefined ? { filename: part.filename } : {}),
    ...(part.partContentType !== undefined ? { partContentType: part.partContentType } : {}),
    rawBody: part.rawBody, isFile, isFlightControl, ...(jsonRoot !== undefined ? { jsonRoot } : {}), dirty: false,
  }
}

type MultipartFrame = NonNullable<WireFramingState['multipart']>
/** Multipart (and Next-Flight multipart) framing over THE shared RFC 2046 decoder; `undefined` when unparseable. */
export function decodeMultipartFraming(ct: string | undefined, body: string | undefined, isFlight: boolean): MultipartFrame | undefined {
  const env = decodeMultipartEnvelope(ct, body)
  if (!env) return undefined
  const { boundary, eol, preamble, epilogue } = env
  return { boundary, eol, preamble, epilogue, parts: env.parts.map((part, i) => framePart(part, i, isFlight)) }
}

export function serializeMultipartEnvelope(mp: NonNullable<WireFramingState['multipart']>): string {
  const { boundary, eol, preamble, epilogue, parts } = mp
  let out = preamble
  for (const part of parts) {
    const body = part.dirty && part.jsonRoot !== undefined ? JSON.stringify(part.jsonRoot) : part.rawBody
    out += `--${boundary}${eol}${part.rawHeaders}${part.headerSeparator}${body}${eol}`
  }
  out += `--${boundary}--${epilogue}`
  return out
}

function buildMultipartPartNode(part: MultipartPartFrame, idx: number, slotPath: string, isFlight: boolean, ctx: BuildIndexCtx): SlotNode {
  const flightPrefix = isFlight ? flightFormPrefix(part.name) : null
  const meta: Record<string, unknown> = {
    multipart: true,
    partName: part.name,
    ...(part.partContentType ? { partContentType: part.partContentType } : {}),
    ...(part.filename !== undefined ? { filename: part.filename } : {}),
    ...(isFlight ? { nextFlight: true } : {}),
    ...(part.isFlightControl ? { flightControlPart: true } : {}),
    ...(flightPrefix ? { flightFieldPrefix: flightPrefix.prefix, logicalFieldName: flightPrefix.field } : {}),
  }
  // File parts and Next-Flight `$ACTION_*` control parts are framing, never mutable slots.
  if (part.isFile) {
    return registerGroup(ctx, { path: slotPath, name: part.name, location: 'body', kind: 'file', mutable: false, meta })
  }
  if (part.isFlightControl) {
    return registerGroup(ctx, { path: slotPath, name: part.name, location: 'body', kind: 'scalar', value: part.rawBody, mutable: false, meta })
  }
  if (part.jsonRoot !== undefined) {
    const mk = (jp: JsonPath): SlotTarget => ({ kind: 'body_multipart_json', partIndex: idx, jsonPath: jp })
    return buildJsonSubtree(part.jsonRoot, slotPath, part.name, 'body', [], mk, ctx, meta, { markFlightSentinels: isFlight })
  }
  const leaf: SlotNode = { path: slotPath, name: part.name, location: 'body', kind: 'scalar', value: part.rawBody, mutable: true, meta }
  return registerLeaf(ctx, leaf, { kind: 'body_multipart_text', partIndex: idx })
}

export function buildMultipartBody(multipart: NonNullable<FramingInput['multipart']>, isFlight: boolean, ctx: BuildIndexCtx): SlotNode {
  const seenNames = new Map<string, number>()
  const partChildren = multipart.parts.map((part, idx) =>
    buildMultipartPartNode(part, idx, occurrenceSlotPath(seenNames, 'body', part.name), isFlight, ctx),
  )
  const meta = { multipart: true, boundary: multipart.boundary, ...(isFlight ? { nextFlight: true } : {}) }
  return registerGroup(ctx, { path: 'body', name: 'body', location: 'body', kind: 'object', mutable: false, children: partChildren, meta })
}

export function patchMultipartFraming(f: WireFramingState, target: SlotTarget, slotPath: string, nextValue: SlotValue): FramingInput | null {
  if (target.kind !== 'body_multipart_text' && target.kind !== 'body_multipart_json') return null
  const mp = f.multipart
  if (!mp) throw new Error(`slot-codec: missing multipart framing for "${slotPath}"`)
  let patchPart: (p: MultipartPartFrame) => MultipartPartFrame
  if (target.kind === 'body_multipart_text') {
    const strVal = String(nextValue ?? '')
    patchPart = p => ({ ...p, rawBody: strVal, dirty: true })
  } else {
    const origPart = mp.parts[target.partIndex]
    if (!origPart || origPart.jsonRoot === undefined) {
      throw new Error(`slot-codec: missing multipart JSON part for "${slotPath}"`)
    }
    const nextPartJson = writeJsonSlot(origPart.jsonRoot, target.jsonPath, nextValue, { flight: f.format === 'next-flight-multipart' })
    patchPart = p => ({ ...p, jsonRoot: nextPartJson, rawBody: JSON.stringify(nextPartJson), dirty: true })
  }
  const nextParts = mp.parts.map((p, i) => (i === target.partIndex ? patchPart(p) : p))
  return { ...f, multipart: { ...mp, parts: nextParts }, bodyDirty: true }
}

// ---------------------------------------------------------------------------
// tRPC (plain JSON / SuperJSON / batch)
// ---------------------------------------------------------------------------

/** tRPC format detection; `null` when the request is not a tRPC call. */
export function detectTrpcFormat(
  input: WireEnvelopeInput,
  pathOnly: string,
  queryEntries: readonly RawKeyValueEntry[],
): WireEnvelopeFormat | null {
  const procs = trpcProceduresOf(pathOnly)
  if (input.transport !== 'trpc' && !procs) return null
  const rawPayload = input.method.toUpperCase() === 'GET'
    ? parseJsonSafe(queryEntries.find(e => e.key === 'input')?.value)
    : parseJsonSafe(input.body)
  // Batch ONLY on `batch=1|true` or comma-joined procedures: a single procedure's array / numeric-key input is not a batch.
  const batchQuery = queryEntries.some(e => e.key === 'batch' && (e.value === '1' || e.value === 'true'))
  const commaBatch = procs ? procs.length > 1 : (pathOnly.split('/').pop() ?? '').includes(',')
  if (batchQuery || commaBatch) return 'trpc-batch'
  return rawPayload.ok && isSuperJsonEnvelope(rawPayload.value) ? 'trpc-superjson' : 'trpc-json'
}

function trpcMetaFor(val: unknown, isBatch: boolean): NonNullable<WireFramingState['trpc']> {
  const unwrapped = !isBatch ? val : isNumericBatchObj(val) ? val['0'] : Array.isArray(val) ? val[0] : val
  return { isBatch, ...(isBatch ? { batchKind: Array.isArray(val) ? 'array' : 'object' } : {}), superjson: isSuperJsonEnvelope(unwrapped) }
}

/**
 * Decode tRPC framing. GET calls carry the payload in the `input` query entry (annotated in place
 * on `queryEntries`); other methods carry it in the JSON body (returned as `jsonRoot`).
 */
export function decodeTrpcFraming(
  method: string, format: WireEnvelopeFormat, queryEntries: RawKeyValueEntry[], body: string | undefined,
): { jsonRoot?: unknown; trpc?: NonNullable<WireFramingState['trpc']> } {
  const isBatch = format === 'trpc-batch'
  if (method === 'GET') {
    const idx = queryEntries.findIndex(e => e.key === 'input')
    if (idx < 0) return {}
    const parsed = parseJsonSafe(queryEntries[idx]!.value)
    if (!parsed.ok) return {}
    queryEntries[idx] = { ...queryEntries[idx]!, jsonRoot: parsed.value, jsonKind: 'trpc' }
    return { trpc: trpcMetaFor(parsed.value, isBatch) }
  }
  const parsed = parseJsonSafe(body)
  if (!parsed.ok) return {}
  return { jsonRoot: parsed.value, trpc: trpcMetaFor(parsed.value, isBatch) }
}

export function buildTrpcPayloadNode(
  value: unknown, slotPath: string, name: string, location: SlotLocation, jsonPath: JsonPath,
  makeTarget: (jp: JsonPath) => SlotTarget, ctx: BuildIndexCtx, isBatch: boolean, batchIndex?: string,
): SlotNode {
  if (isBatch && batchIndex === undefined && (Array.isArray(value) || isNumericBatchObj(value))) {
    const keys: (string | number)[] = Array.isArray(value) ? Array.from(value, (_, i) => i) : Object.keys(value)
    const children = keys.map(k =>
      buildTrpcPayloadNode((value as Record<string | number, unknown>)[k], joinSlotPath(slotPath, k), String(k), location, [...jsonPath, k], makeTarget, ctx, true, String(k)),
    )
    const node: SlotNode = {
      path: slotPath, name, location, kind: Array.isArray(value) ? 'array' : 'object', mutable: false, children, meta: { trpc: true, batch: true },
    }
    ctx.nodes.set(slotPath, node)
    ctx.targets.set(slotPath, makeTarget(jsonPath))
    return node
  }

  if (isSuperJsonEnvelope(value)) {
    const metaInfo: Record<string, unknown> = { trpc: true, superjson: true, ...(batchIndex !== undefined ? { batchIndex } : {}) }
    const innerName = isScalar(value.json) ? 'input' : 'json'
    const innerPath = joinSlotPath(slotPath, 'json')
    const inner = buildJsonSubtree(value.json, innerPath, innerName, location, [...jsonPath, 'json'], makeTarget, ctx, metaInfo)
    const node: SlotNode = { path: slotPath, name, location, kind: 'object', mutable: false, children: [inner], meta: metaInfo }
    ctx.nodes.set(slotPath, node)
    ctx.targets.set(slotPath, makeTarget(jsonPath))
    return node
  }

  const metaInfo: Record<string, unknown> = { trpc: true, superjson: false, ...(batchIndex !== undefined ? { batchIndex } : {}) }
  return buildJsonSubtree(value, slotPath, isScalar(value) ? 'input' : name, location, jsonPath, makeTarget, ctx, metaInfo)
}

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 (single + batch), allowlisted headers, control guards & batch projection
// ---------------------------------------------------------------------------

function isJsonRpcCallObj(v: unknown): v is Record<string, unknown> {
  if (!isPlainObj(v) || typeof v.method !== 'string' || !isJsonRpcMethodName(v.method)) return false
  return v.jsonrpc === '2.0' || ('id' in v && 'params' in v)
}

type ParsedJson = { ok: true; value: unknown } | { ok: false }
export function detectJsonRpcFormat(input: WireEnvelopeInput, parsedBody: ParsedJson): WireEnvelopeFormat | null {
  if (!parsedBody.ok) return null
  const val = parsedBody.value
  if ((Array.isArray(val) && val.length > 0 && val.every(isJsonRpcCallObj)) || isJsonRpcCallObj(val)) return 'jsonrpc'
  return input.transport === 'jsonrpc' && (isPlainObj(val) || Array.isArray(val)) ? 'jsonrpc' : null
}

function buildJsonRpcCallNode(
  call: Record<string, unknown>, slotPath: string, name: string,
  jsonPath: JsonPath, batchIndex: number | undefined, ctx: BuildIndexCtx,
): SlotNode {
  const baseMeta: Record<string, unknown> = { jsonrpc: true, ...(batchIndex !== undefined ? { batchIndex } : {}) }
  const children: SlotNode[] = []
  for (const key of ['jsonrpc', 'method', 'id'] as const) {
    if (!(key in call)) continue
    const v = call[key]
    children.push(registerGroup(ctx, {
      path: joinSlotPath(slotPath, key), name: key, location: 'body', kind: isScalar(v) ? 'scalar' : 'object',
      ...(isScalar(v) ? { value: v } : {}), mutable: false, meta: { ...baseMeta, protocolControl: true },
    }))
  }
  if ('params' in call && call.params !== undefined) {
    const pPath = joinSlotPath(slotPath, 'params'), jpBase = [...jsonPath, 'params']
    const mk = (jp: JsonPath): SlotTarget => ({ kind: 'body_json', jsonPath: jp })
    children.push(buildJsonSubtree(call.params, pPath, 'params', 'body', jpBase, mk, ctx, baseMeta))
  }
  return registerGroup(ctx, { path: slotPath, name, location: 'body', kind: 'object', mutable: false, children, meta: baseMeta })
}

export function buildJsonRpcBody(jsonRoot: unknown, ctx: BuildIndexCtx): SlotNode | null {
  if (Array.isArray(jsonRoot)) {
    const children: SlotNode[] = []
    jsonRoot.forEach((item, idx) => {
      if (isPlainObj(item)) children.push(buildJsonRpcCallNode(item, joinSlotPath('body', idx), String(idx), [idx], idx, ctx))
    })
    const meta = { jsonrpc: true, batch: true }
    return registerGroup(ctx, { path: 'body', name: 'body', location: 'body', kind: 'array', mutable: false, children, meta })
  }
  return isPlainObj(jsonRoot) ? buildJsonRpcCallNode(jsonRoot, 'body', 'body', [], undefined, ctx) : null
}

export function normalizeHeaderNameSet(names: Iterable<string> | undefined): ReadonlySet<string> | undefined {
  if (!names) return undefined
  const out = new Set<string>()
  for (const n of names) { const t = n.trim().toLowerCase(); if (t) out.add(t) }
  return out.size > 0 ? out : undefined
}
function isRfcImmutableHeader(name: string): boolean {
  const lower = name.trim().toLowerCase()
  return RFC_IMMUTABLE_HEADERS.has(lower) || lower.startsWith('sec-')
}
export function isMutableHeaderSlot(name: string, allow?: ReadonlySet<string>, cred?: ReadonlySet<string>): boolean {
  const lower = name.trim().toLowerCase()
  return !isRfcImmutableHeader(lower) && !cred?.has(lower) && Boolean(allow?.has(lower))
}
export function buildHeaderSlots(
  headers: Readonly<Record<string, string>>, allow: ReadonlySet<string> | undefined,
  cred: ReadonlySet<string> | undefined, ctx: BuildIndexCtx,
): SlotNode | null {
  const seen = new Set<string>(), children: SlotNode[] = []
  for (const [rawKey, val] of Object.entries(headers)) {
    const lower = rawKey.trim().toLowerCase()
    if (!lower || seen.has(lower)) continue
    seen.add(lower)
    const base = { path: joinSlotPath('header', lower), name: lower, location: 'header' as const, kind: 'scalar' as const }
    if (isRfcImmutableHeader(lower) || cred?.has(lower)) {
      children.push(registerGroup(ctx, { ...base, mutable: false, meta: { headerName: rawKey, protocolControl: true } }))
    } else if (allow?.has(lower)) {
      const n = { ...base, value: val, mutable: true, meta: { headerName: rawKey } }
      children.push(registerLeaf(ctx, n, { kind: 'header', headerKey: rawKey }))
    } else {
      children.push(registerGroup(ctx, { ...base, value: val, mutable: false, meta: { headerName: rawKey } }))
    }
  }
  const grp = { path: 'header', name: 'header', location: 'header' as const, kind: 'object' as const, mutable: false, children }
  return children.length === 0 ? null : registerGroup(ctx, grp)
}
const HEADER_SLOT_PREFIX = 'header.'
/** Canonical slot path: header slots are case-insensitive (`header.X-Team-Id` -> `header.x-team-id`). */
export function normalizeSlotPath(slotPath: string): string {
  if (slotPath.slice(0, HEADER_SLOT_PREFIX.length).toLowerCase() !== HEADER_SLOT_PREFIX) return slotPath
  return joinSlotPath('header', unescapeBackslashes(slotPath.slice(HEADER_SLOT_PREFIX.length)).trim().toLowerCase())
}

/** `$<digits>` positional segment index (`$0` -> `0`), else `undefined`. */
const dollarIndexOf = (seg: string): string | undefined => (seg.startsWith('$') && isDigitString(seg.slice(1)) ? seg.slice(1) : undefined)
/** Bracketed array indexes as dotted segments (`a[0].b` -> `a.0.b`); a non-numeric `[...]` stays verbatim. */
function dotBracketIndexes(slotPath: string): string {
  let out = ''
  for (let i = 0; i < slotPath.length; i += 1) {
    const digits = slotPath[i] === '[' ? leadingDigits(slotPath.slice(i + 1)) : 0
    if (digits > 0 && slotPath[i + 1 + digits] === ']') {
      out += `.${slotPath.slice(i + 1, i + 1 + digits)}`
      i += digits + 1
    } else out += slotPath[i]
  }
  return out
}

/**
 * Positional array-slot aliases: `body[0].surveyId` / `body.$0.surveyId` name the same JSON node as the canonical
 * `body.0.surveyId` the slot tree indexes. Aliases are only consulted when the literal path does not exist, so a JSON
 * key that really is `"$0"` / `"a[0]"` always wins (PutGet never retargets a real key).
 */
function slotPathAliases(slotPath: string): string[] {
  if (!slotPath.includes('[') && !slotPath.includes('$')) return []
  const dotted = dotBracketIndexes(slotPath)
  const numeric = dotted.split('.').map(seg => dollarIndexOf(seg) ?? seg).join('.')
  return [...new Set([dotted, numeric])].filter(p => p !== slotPath)
}

/** Resolve a caller-supplied slot path to the tree's canonical node path (exact first, then positional aliases). */
export function resolveSlotPath(tree: SlotTree, slotPath: string): string {
  if (tree.nodes.has(slotPath) || tree.framing.targets.has(slotPath)) return slotPath
  for (const alias of slotPathAliases(slotPath)) {
    if (tree.nodes.has(alias) || tree.framing.targets.has(alias)) return alias
  }
  return slotPath
}
export function isImmutableProtocolControlSlot(tree: SlotTree, rawSlotPath: string): boolean {
  const slotPath = normalizeSlotPath(rawSlotPath)
  const existing = tree.nodes.get(slotPath)
  if (existing && (!existing.mutable || existing.meta?.protocolControl === true || existing.meta?.flightControlPart === true)) return true
  if (slotPath.startsWith('header.')) {
    const name = unescapeBackslashes(slotPath.slice(7))
    return !isMutableHeaderSlot(name, tree.framing.allowHeaderNames, tree.framing.credentialHeaders)
  }
  const parts = slotPath.split('.')
  const key = parts.length === 2 ? parts[1] : parts.length === 3 && isDigitString(parts[1] ?? '') ? parts[2] : ''
  const isRpcCtrl = tree.format === 'jsonrpc' && Object.hasOwn(JSONRPC_CONTROL_KEYS, key ?? '')
  const isGqlCtrl = tree.format === 'graphql-json' && Object.hasOwn(GQL_CONTROL_KEYS, key ?? '')
  if (isRpcCtrl || isGqlCtrl) return true
  return (tree.format === 'trpc-superjson' || tree.format === 'trpc-batch') && parts[parts.length - 1] === 'meta' && !existing?.mutable
}

/** Re-join raw query / form entries verbatim (`k=v` keeps its original bytes, a bare `k` stays bare). */
export function serializeRawKvList(entries: readonly RawKeyValueEntry[]): string {
  return entries.map(e => (e.hasEquals ? `${e.rawKey}=${e.rawValue}` : e.rawKey)).join('&')
}

/** Rewrite an existing `Content-Length` to the re-encoded body's byte length (dropped when the body is gone). */
export function updateContentLengthHeader(headers: Readonly<Record<string, string>>, body: string | undefined): Record<string, string> {
  const out: Record<string, string> = { ...headers }
  const clKey = Object.keys(out).find(k => k.toLowerCase() === 'content-length')
  if (clKey && body === undefined) delete out[clKey]
  else if (clKey) out[clKey] = String(new TextEncoder().encode(body ?? '').byteLength)
  return out
}
