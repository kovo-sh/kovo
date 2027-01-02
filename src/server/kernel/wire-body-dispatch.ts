/**
 * Wire body dispatch (R3-05 confirmation kernel; extracted from `wire-leaves.ts`): the leaf sink, the bounded JSON leaf
 * walk and every body decoder (JSON, NDJSON, Next.js Flight, SSE, XML / SVG, form, multipart) behind one exhaustive
 * {@link decodeBody} dispatch. {@link decodeWireBody} tries the declared media type first, then the strict-first sniff
 * order. HTML is deliberately absent from the sniff order and from body leaves: it is decoded only as veto-direction text
 * (`wire-html-leaves.ts`). Pure, synchronous, zero I/O; every recursion / size dimension sets `truncated` on overflow.
 */
import { frameFlightLines } from '../core/http/flight-framing.ts'
import { isFlightMediaType } from '../core/http/next-flight.ts'
import { isNdjsonMediaType } from '../core/http/stream-horizon.ts'
import { xmlRefusedForStrictness, tokenizeXml } from '../core/http/xml-wire-codec.ts'
import { parseWireJsonText } from '../core/json/wire-json.ts'
import { parseSseStream, sseCreditEvents } from './wire-event-leaves.ts'

export type WireLeafFormat =
  | 'json'
  | 'ndjson'
  | 'flight'
  | 'form'
  | 'multipart'
  | 'xml'
  | 'sse'
  | 'hdr'
  | 'cookie'
export type WireBodyFormat = Exclude<WireLeafFormat, 'hdr' | 'cookie'>
export type WireLeafKind = 'string' | 'number' | 'boolean'

declare const WIRE_NUMERAL: unique symbol
/** The decimal spelling of a decoded JSON number; only {@link wireNumeral} mints one. */
export type WireNumeral = string & { readonly [WIRE_NUMERAL]: true }
/** The one number -> leaf text conversion of the wire plane (the double's shortest round-trip spelling). */
export const wireNumeral = (n: number): WireNumeral => String(n) as WireNumeral

interface WireLeafBase {
  /** Canonical path (`<format>:<locator>`). */
  readonly path: string
  readonly format: WireLeafFormat
  /** Nearest object key / field / element / header name (`''` at a keyless root). */
  readonly key: string
}
/** One scalar leaf; `value` is the untrimmed text of the scalar, a number's always a {@link WireNumeral}. */
export type WireLeaf =
  | (WireLeafBase & { readonly kind: 'number'; readonly value: WireNumeral })
  | (WireLeafBase & { readonly kind: 'string' | 'boolean'; readonly value: string })

// kovo-cap: physical:WIRE_DEPTH — recursion ceiling for every nested format (JSON / Flight / SSE data / XML).
const MAX_WIRE_DEPTH = 32
// kovo-cap: physical:WIRE_LEAVES — total leaves per message (headers + body) before `truncated`.
export const MAX_WIRE_LEAVES = 4096

const IDENT_KEY_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/
const XML_SPACE_RE = /\s/

const jsonSeg = (key: string): string =>
  IDENT_KEY_RE.test(key) ? `.${key}` : `[${JSON.stringify(key)}]`

// --- Bounded JSON leaf walk ---

export interface JsonLeafWalkOptions {
  /** Node depth (root = 0) above which a node overflows (<= `MAX_WIRE_DEPTH`). */
  readonly maxDepth?: number
  /** Visiting a node once this many leaves were emitted overflows (<= `MAX_WIRE_LEAVES`). */
  readonly maxLeaves?: number
  /** Longer arrays overflow (`truncate` visits the first `maxArrayItems`). */
  readonly maxArrayItems?: number
  /** `fail` aborts on the first overflow (`ok: false`); `truncate` (default) skips the excess. */
  readonly onOverflow?: 'truncate' | 'fail'
  readonly sortKeys?: boolean
  readonly skipKey?: (key: string) => boolean
  /** Per candidate leaf in visit order; rejected leaves are neither emitted nor counted. */
  readonly admit?: (leaf: WireLeaf) => boolean
  /** Canonical path prefix before `$` (default `json:`). */
  readonly prefix?: string
  readonly format?: WireLeafFormat
}
export interface JsonLeafWalk {
  readonly ok: boolean
  readonly truncated: boolean
  readonly leaves: readonly WireLeaf[]
}

export function assertNever(x: never): never {
  throw new TypeError(`unhandled wire variant (${typeof x})`)
}

const clampInt = (v: number | undefined, dflt: number, max: number): number =>
  v === undefined || !Number.isFinite(v) ? dflt : Math.max(0, Math.min(Math.floor(v), max))

/** Deterministic bounded scalar-leaf walk of an already-parsed JSON value (`null` / `undefined` never emit). */
export function walkJsonLeaves(root: unknown, opts: JsonLeafWalkOptions = {}): JsonLeafWalk {
  const maxDepth = clampInt(opts.maxDepth, MAX_WIRE_DEPTH, MAX_WIRE_DEPTH)
  const maxLeaves = clampInt(opts.maxLeaves, MAX_WIRE_LEAVES, MAX_WIRE_LEAVES)
  const maxArray = clampInt(opts.maxArrayItems, MAX_WIRE_LEAVES, MAX_WIRE_LEAVES)
  const fail = opts.onOverflow === 'fail',
    format = opts.format ?? 'json',
    prefix = opts.prefix ?? 'json:'
  const leaves: WireLeaf[] = []
  let truncated = false,
    aborted = false
  const overflow = (): void => {
    truncated = true
    if (fail) aborted = true
  }
  const visit = (node: unknown, depth: number, path: string, key: string): void => {
    if (aborted) return
    if (depth > maxDepth || leaves.length >= maxLeaves) return overflow()
    if (node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number' || typeof node === 'boolean') {
      const at = { path: prefix + path, format, key }
      const leaf: WireLeaf =
        typeof node === 'number'
          ? { ...at, kind: 'number', value: wireNumeral(node) }
          : typeof node === 'string'
            ? { ...at, kind: 'string', value: node }
            : { ...at, kind: 'boolean', value: node ? 'true' : 'false' }
      if (!opts.admit || opts.admit(leaf)) leaves.push(leaf)
      return
    }
    if (Array.isArray(node)) {
      if (node.length > maxArray) overflow()
      const n = Math.min(node.length, maxArray)
      for (let i = 0; i < n && !aborted; i++) visit(node[i], depth + 1, `${path}[${i}]`, key)
      return
    }
    if (typeof node !== 'object') return fail ? overflow() : undefined
    const keys = Object.keys(node)
    if (opts.sortKeys) keys.sort()
    for (const k of keys) {
      if (aborted) return
      if (opts.skipKey?.(k)) continue
      visit((node as Record<string, unknown>)[k], depth + 1, path + jsonSeg(k), k)
    }
  }
  try {
    visit(root, 0, '$', '')
  } catch {
    // Exotic getters / proxies: report a fail-closed overflow rather than a partial leaf set.
    return { ok: false, truncated: true, leaves }
  }
  return { ok: !aborted, truncated, leaves }
}

// --- Leaf sink & body decoders ---

export interface Sink {
  readonly leaves: WireLeaf[]
  truncated: boolean
  readonly cap: number
}
export const newSink = (cap: number): Sink => ({ leaves: [], truncated: false, cap })
export function push(s: Sink, leaf: WireLeaf): boolean {
  if (s.leaves.length >= s.cap) {
    s.truncated = true
    return false
  }
  s.leaves.push(leaf)
  return true
}
export const room = (s: Sink): number => Math.max(0, s.cap - s.leaves.length)
export function walkInto(s: Sink, root: unknown, prefix: string, format: WireLeafFormat): void {
  const w = walkJsonLeaves(root, { prefix, format, maxLeaves: room(s) })
  for (const l of w.leaves) push(s, l)
  if (w.truncated) s.truncated = true
}
export const looksJson = (t: string): boolean => {
  const c = t[0]
  return (
    c === '{' ||
    c === '[' ||
    c === '"' ||
    c === '-' ||
    (c !== undefined && c >= '0' && c <= '9') ||
    t === 'true' ||
    t === 'false' ||
    t === 'null'
  )
}
/** The canonical wire-JSON reading; a repeated key keeps its last copy here and every caller marks the set `truncated`. */
function parseJson(text: string): { ok: true; value: unknown } | { ok: false } {
  const read = parseWireJsonText(text)
  switch (read.kind) {
    case 'unique':
      return { ok: true, value: read.value }
    case 'duplicate_key':
      return { ok: true, value: read.lastWins }
    case 'invalid_or_truncated':
      return { ok: false }
    default:
      return assertNever(read)
  }
}
export const stringLeaf = (
  path: string,
  format: WireLeafFormat,
  key: string,
  value: string,
): WireLeaf => ({ path, format, key, kind: 'string', value })

type Decoder = (body: string, sink: Sink, boundary: string | null) => boolean

/** A JSON document that repeats a key inside one object is lossy (last-wins fold, as in {@link decodeNdjson}): the
 * shadowed value is never a leaf, so the set is `truncated` (no consumer may read that value as absent). */
const decodeJson: Decoder = (body, sink) => {
  const t = body.trim()
  if (!t || !looksJson(t)) return false
  const p = parseJson(t)
  if (!p.ok) return false
  walkInto(sink, p.value, 'json:', 'json')
  if (repeatsJsonKey(t)) sink.truncated = true
  return true
}

/**
 * NDJSON / JSON Lines (declared media type only, never sniffed), the same unit rule as the gateway's stream capture: a
 * record is one LF-terminated non-blank line (one trailing CR stripped). Records are independent JSON documents (an
 * escaped JSON text never holds a raw LF), so framing is unambiguous. An unterminated last line is a trailing fragment:
 * never read, and it marks the set `truncated`. A record `JSON.parse` refuses is unreadable: never a leaf, and it marks
 * the set `truncated` too (absence fails closed). A record that repeats a key inside one object is lossy: `JSON.parse`
 * folds it last-wins and drops the shadowed value a first-wins server may read, so the set is `truncated` (no consumer
 * may treat that value as absent from the request; post-merge P0 bf053cbe22ee). A full sink stops the walk (`truncated`).
 */
const decodeNdjson: Decoder = (body, sink) => {
  const lines = body.split('\n')
  const fragment = lines.pop() ?? ''
  let records = 0
  for (const line of lines) {
    const t = (line.endsWith('\r') ? line.slice(0, -1) : line).trim()
    if (t === '') continue
    if (room(sink) === 0) {
      sink.truncated = true
      break
    }
    const parsed = looksJson(t) ? parseJson(t) : { ok: false as const }
    if (parsed.ok) walkInto(sink, parsed.value, `ndjson:${records}:`, 'ndjson')
    if (!parsed.ok || repeatsJsonKey(t)) sink.truncated = true
    records++
  }
  if (fragment.trim() !== '') sink.truncated = true
  return records > 0 || fragment.trim() !== ''
}

/**
 * True when a raw JSON body text repeats a decoded key inside one object. The codec's `JSON.parse` folds it last-wins,
 * while a first-wins server or gateway may route on the shadowed value (an operation selector such as `method`,
 * `operationName`, or `query`), so the body names no single observed operation. Keys are JSON-decoded, so an escaped
 * spelling of the same key also counts; an undecodable key literal fails closed as a repeat.
 */
export function repeatsJsonKey(body: unknown): boolean {
  if (typeof body !== 'string') return false
  const s = body.trim()
  if (!s.startsWith('{') && !s.startsWith('[')) return false
  const stack: Array<Set<string> | null> = []
  for (let i = 0; i < s.length; i += 1) {
    const ch = s[i]
    if (ch === '{') stack.push(new Set<string>())
    else if (ch === '[') stack.push(null)
    else if (ch === '}' || ch === ']') stack.pop()
    else if (ch === '"') {
      let j = i + 1
      while (j < s.length && s[j] !== '"') j += s[j] === '\\' ? 2 : 1
      let k = j + 1
      while (s[k] === ' ' || s[k] === '\t' || s[k] === '\n' || s[k] === '\r') k += 1
      const keys = stack[stack.length - 1]
      if (s[k] === ':' && keys) {
        const key = parseJson(s.slice(i, j + 1))
        if (!key.ok || typeof key.value !== 'string' || keys.has(key.value)) return true
        keys.add(key.value)
      }
      i = j
    }
  }
  return false
}

/** Flight rows through the shared framer: every non-blank line must frame as an `<id>:` row; `T` chunks are text. A row
 * that repeats a JSON key is lossy (last-wins fold, as in {@link decodeNdjson}) and marks the set `truncated`. */
const decodeFlight: Decoder = (body, sink) => {
  const framed = frameFlightLines(body)
  let decoded = 0
  for (const f of framed.frames) {
    switch (f.kind) {
      case 'chunk':
        if (f.text === null) break
        push(sink, stringLeaf(`flight:${f.id}:$`, 'flight', '', f.text))
        decoded++
        break
      case 'row': {
        if (!looksJson(f.payload)) break
        const parsed = parseJson(f.payload)
        if (!parsed.ok) break
        walkInto(sink, parsed.value, `flight:${f.id}:`, 'flight')
        if (repeatsJsonKey(f.payload)) sink.truncated = true
        decoded++
        break
      }
      case 'hint':
      case 'unframed':
        return false
      default:
        return assertNever(f)
    }
  }
  if (framed.truncated) sink.truncated = true
  return decoded > 0
}

/**
 * WHATWG `text/event-stream`, credit polarity (`wire-event-leaves.ts`): only blank-line-dispatched events become leaves
 * (the last event id persists). A trailing fragment is never read and marks the set `truncated` (absence fails closed), as
 * does JSON `data` that repeats a key (last-wins fold, as in {@link decodeNdjson}).
 */
const decodeSse: Decoder = (body, sink) => {
  const parse = parseSseStream(body)
  if (parse.kind === 'not_event_stream') return false
  const credit = sseCreditEvents(parse)
  credit.events.forEach(({ event, id, data }, n) => {
    if (event) push(sink, stringLeaf(`sse:${n}:event`, 'sse', 'event', event))
    if (id) push(sink, stringLeaf(`sse:${n}:id`, 'sse', 'id', id))
    const t = data.trim(),
      parsed = t && looksJson(t) ? parseJson(t) : { ok: false as const }
    if (parsed.ok) walkInto(sink, parsed.value, `sse:${n}:`, 'sse')
    if (parsed.ok && repeatsJsonKey(t)) sink.truncated = true
    if (!parsed.ok) push(sink, stringLeaf(`sse:${n}:$`, 'sse', 'data', data))
  })
  if (credit.dropped !== null) sink.truncated = true
  return true
}

/** XML / SVG through the shared fail-closed tokenizer: element text + attributes become leaves (no DTD, no XXE). */
const decodeXml: Decoder = (body, sink) => {
  const stack: { readonly name: string; readonly path: string; text: string }[] = []
  const res = tokenizeXml(body, {
    open: (name, attrs, depth) => {
      if (depth >= MAX_WIRE_DEPTH) return false
      const path = `${depth > 0 ? stack[depth - 1]!.path : 'xml:'}/${name}`
      for (const [an, v] of attrs) push(sink, stringLeaf(`${path}/@${an}`, 'xml', an, v))
      stack.push({ name, path, text: '' })
      return true
    },
    text: chunk => {
      stack[stack.length - 1]!.text += chunk
    },
    close: () => {
      const top = stack.pop()!,
        t = top.text.trim()
      if (t) push(sink, stringLeaf(top.path, 'xml', top.name, t))
    },
  })
  if (res === 'stopped') sink.truncated = true
  return res !== 'malformed'
}

/** Strict: a broken escape keeps the whole raw text, so a leaf never credits a match on a guessed spelling. */
export function safeDecodeComponent(s: string): string {
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}
/** `application/x-www-form-urlencoded`; sniffing only accepts whitespace-free `k=v(&k=v)*` text. */
const decodeForm: Decoder = (body, sink) => {
  const t = body.trim()
  if (
    !t ||
    !t.includes('=') ||
    XML_SPACE_RE.test(t) ||
    t.startsWith('{') ||
    t.startsWith('[') ||
    t.startsWith('<')
  )
    return false
  const pairs = t.split('&')
  for (const pair of pairs) if (!pair || pair.startsWith('=')) return false
  for (const pair of pairs) {
    const eq = pair.indexOf('=')
    const name = safeDecodeComponent((eq < 0 ? pair : pair.slice(0, eq)).replaceAll('+', ' '))
    const value = eq < 0 ? '' : safeDecodeComponent(pair.slice(eq + 1).replaceAll('+', ' '))
    if (!push(sink, stringLeaf(`form:${name}`, 'form', name, value))) break
  }
  return true
}

export function headerParams(value: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of value.split(';').slice(1)) {
    const eq = part.indexOf('=')
    if (eq < 0) continue
    const k = part.slice(0, eq).trim().toLowerCase()
    let v = part.slice(eq + 1).trim()
    if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1)
    if (k && !out.has(k)) out.set(k, v)
  }
  return out
}
/** `multipart/form-data` text parts (boundary from the header, or sniffed from a leading `--<token>` line). */
const decodeMultipart: Decoder = (body, sink, declaredBoundary) => {
  let boundary = declaredBoundary
  if (!boundary) {
    const first = body.slice(0, Math.max(0, body.indexOf('\n'))).replace(/\r$/, '')
    if (!first.startsWith('--') || first.length < 3 || XML_SPACE_RE.test(first)) return false
    boundary = first.slice(2)
  }
  const delim = `--${boundary}`
  if (!body.startsWith(delim)) return false
  let p = delim.length,
    parts = 0,
    closed = false
  while (p < body.length) {
    if (body.startsWith('--', p)) {
      closed = true
      break
    }
    const next = body.indexOf(delim, p)
    if (next < 0) break
    const part = body
      .slice(p, next)
      .replace(/^\r?\n/, '')
      .replace(/\r?\n$/, '')
    const sep = part.search(/\r?\n\r?\n/)
    if (sep < 0) return false
    const head = part.slice(0, sep),
      content = part.slice(sep).replace(/^\r?\n\r?\n/, '')
    let name = ''
    for (const hl of head.split(/\r?\n/)) {
      const c = hl.indexOf(':')
      if (c > 0 && hl.slice(0, c).trim().toLowerCase() === 'content-disposition')
        name = headerParams(hl.slice(c + 1)).get('name') ?? ''
    }
    if (name) push(sink, stringLeaf(`multipart:${name}`, 'multipart', name, content))
    parts++
    p = next + delim.length
  }
  if (!closed) sink.truncated = true
  return parts > 0
}

/** Named dispatch (exhaustive over `WireBodyFormat`) so every decoder stays on the kernel call graph. */
function decodeBody(
  fmt: WireBodyFormat,
  body: string,
  sink: Sink,
  boundary: string | null,
): boolean {
  switch (fmt) {
    case 'json':
      return decodeJson(body, sink, null)
    case 'ndjson':
      return decodeNdjson(body, sink, null)
    case 'flight':
      return decodeFlight(body, sink, null)
    case 'sse':
      return decodeSse(body, sink, null)
    case 'xml':
      return decodeXml(body, sink, null)
    case 'multipart':
      return decodeMultipart(body, sink, boundary)
    case 'form':
      return decodeForm(body, sink, null)
    default:
      return assertNever(fmt)
  }
}
/** Sniff order: strict grammars first; form (the loosest) last. NDJSON is declared-only (never sniffed). */
const SNIFF_ORDER: readonly WireBodyFormat[] = Object.freeze([
  'json',
  'flight',
  'sse',
  'xml',
  'multipart',
  'form',
])

export function declaredBodyFormat(mediaType: string): WireBodyFormat | null {
  if (mediaType === 'application/json' || mediaType === 'text/json' || mediaType.endsWith('+json'))
    return 'json'
  if (isNdjsonMediaType(mediaType)) return 'ndjson'
  if (isFlightMediaType({ 'content-type': mediaType })) return 'flight'
  if (mediaType === 'text/event-stream') return 'sse'
  if (mediaType === 'application/xml' || mediaType === 'text/xml' || mediaType.endsWith('+xml'))
    return 'xml'
  if (mediaType === 'multipart/form-data') return 'multipart'
  if (mediaType === 'application/x-www-form-urlencoded') return 'form'
  return null
}

/** What a {@link decodeWireBody} call settled on: the decoder that read the text, or `opaque` when none did. */
export type WireBodyDecode =
  | { readonly kind: 'decoded'; readonly format: WireBodyFormat }
  | { readonly kind: 'opaque' }

/**
 * Decodes `body` into `sink` with the first decoder that accepts it (declared media type first, then {@link SNIFF_ORDER}).
 * An unreadable body that is still claimed by a strict grammar (declared XML, refused-but-balanced XML, JSON-shaped
 * text `JSON.parse` refused) marks the sink `truncated`: it is unreadable, never leaf-less (absence fails closed).
 */
export function decodeWireBody(body: string, contentType: string, sink: Sink): WireBodyDecode {
  const mediaType = (contentType.split(';', 1)[0] ?? '').trim().toLowerCase()
  const boundary = headerParams(contentType).get('boundary') || null
  const declared = declaredBodyFormat(mediaType)
  for (const fmt of declared
    ? [declared, ...SNIFF_ORDER.filter(f => f !== declared)]
    : SNIFF_ORDER) {
    const trial = newSink(room(sink))
    if (!decodeBody(fmt, body, trial, boundary)) continue
    for (const l of trial.leaves) push(sink, l)
    if (trial.truncated) sink.truncated = true
    return { kind: 'decoded', format: fmt }
  }
  const t = body.trim()
  const cutJson = t[0] === '{' || t[0] === '[' || (declared === 'json' && looksJson(t))
  if (declared === 'xml' || cutJson || xmlRefusedForStrictness(body)) sink.truncated = true
  return { kind: 'opaque' }
}
