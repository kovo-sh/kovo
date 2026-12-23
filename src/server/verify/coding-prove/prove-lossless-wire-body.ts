/**
 * Lossless request-body grammars for prove-host custody (`layer: verify`): JSON decoded by the RFC 8259 grammar keeping
 * every repeated object key in wire order (never `JSON.parse` last-wins), and the named parts of a header-declared
 * `multipart/form-data` envelope in order. The body view that picks a grammar by the declared media type is
 * `requestBodyViewOf` (`prove-csrf-token-carrier.ts`).
 */
import { decodeMultipartEnvelope } from '../../protocol/operation-ir.ts'

export const isPlainRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** Lossless JSON value: an object keeps EVERY member in wire order, a repeated key included (never last-wins). */
export type JsonNode = string | number | boolean | null | readonly JsonNode[] | JsonObjectNode
export interface JsonObjectNode {
  readonly members: readonly (readonly [string, JsonNode])[]
}

export const isObjectNode = (v: JsonNode): v is JsonObjectNode =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

// @syntactic-regex: wire-grammar RFC 8259 §2 insignificant whitespace.
const JSON_WS_RE = /[ \t\n\r]*/y
// @syntactic-regex: wire-grammar RFC 8259 §7 string token.
const JSON_STRING_RE = /"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y
// @syntactic-regex: wire-grammar RFC 8259 §6 number token.
const JSON_NUMBER_RE = /-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y
// @syntactic-regex: wire-grammar RFC 8259 §3 literal names.
const JSON_LITERALS: readonly (readonly [string, JsonNode])[] = [
  ['true', true],
  ['false', false],
  ['null', null],
]

class MalformedJson extends Error {}

const JSON_ESCAPES: Readonly<Record<string, string>> = {
  '"': '"',
  '\\': '\\',
  '/': '/',
  b: '\b',
  f: '\f',
  n: '\n',
  r: '\r',
  t: '\t',
}
// @syntactic-regex: wire-grammar RFC 8259 §7 escape sequence.
const JSON_ESCAPE_RE = /\\(?:u([0-9a-fA-F]{4})|(.))/g

/** The value of a grammar-checked JSON string token (quotes stripped, escapes resolved; `\u` code units kept as-is). */
const jsonStringValue = (token: string): string =>
  // @syntactic-regex: wire-grammar RFC 8259 §7 escape sequence
  token
    .slice(1, -1)
    .replace(JSON_ESCAPE_RE, (_, hex?: string, ch?: string) =>
      hex === undefined ? JSON_ESCAPES[ch!]! : String.fromCharCode(Number.parseInt(hex, 16)),
    )

/**
 * Strict JSON decode of raw wire text that keeps every repeated object key (`JSON.parse` keeps only the last one, so
 * a token sent first under a repeated key would vanish). The host's own JSON gate applies: only a text opening with
 * an object, array or string is JSON. Malformed text, or nesting deeper than the stack, is `undefined` (undecoded).
 */
export function losslessJsonOf(text: string): JsonNode | undefined {
  const first = text.trimStart()[0]
  if (first !== '{' && first !== '[' && first !== '"') return undefined
  let i = 0
  const take = (re: RegExp): string | null => {
    re.lastIndex = i
    const m = re.exec(text)
    if (m) i = re.lastIndex
    return m ? m[0] : null
  }
  // @syntactic-regex: wire-grammar RFC 8259 §2 insignificant whitespace
  const ws = (): string | null => take(JSON_WS_RE)
  const str = (): string => {
    // @syntactic-regex: wire-grammar RFC 8259 §7 string token
    const raw = take(JSON_STRING_RE)
    if (raw === null) throw new MalformedJson()
    return jsonStringValue(raw)
  }
  const sep = (close: string): boolean => {
    ws()
    const c = text[i++]
    if (c === close) return true
    if (c !== ',') throw new MalformedJson()
    return false
  }
  const value = (): JsonNode => {
    ws()
    const c = text[i]
    if (c === '"') return str()
    if (c === '[' || c === '{') {
      i += 1
      ws()
      const close = c === '[' ? ']' : '}'
      const items: JsonNode[] = []
      const members: (readonly [string, JsonNode])[] = []
      if (text[i] === close) i += 1
      else
        do {
          if (c === '[') items.push(value())
          else {
            ws()
            const key = str()
            ws()
            if (text[i++] !== ':') throw new MalformedJson()
            members.push([key, value()])
          }
        } while (!sep(close))
      return c === '[' ? items : { members }
    }
    const lit = JSON_LITERALS.find(([word]) => text.startsWith(word, i))
    if (lit) {
      i += lit[0].length
      return lit[1]
    }
    // @syntactic-regex: wire-grammar RFC 8259 §6 number token
    const num = take(JSON_NUMBER_RE)
    if (num === null) throw new MalformedJson()
    return Number(num)
  }
  try {
    const root = value()
    ws()
    return i === text.length ? root : undefined
  } catch (err) {
    if (err instanceof MalformedJson || err instanceof RangeError) return undefined
    throw err
  }
}

/** A host-encoded JSON value (no wire text to read) as a node: a JS object cannot hold a repeated key. */
export function jsonNodeOf(v: unknown): JsonNode {
  if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') return v
  if (Array.isArray(v)) return v.map(jsonNodeOf)
  if (isPlainRecord(v)) return { members: Object.entries(v).map(([k, x]) => [k, jsonNodeOf(x)]) }
  return null
}

/** Named `multipart/form-data` parts of the boundary `contentType` declares, in order (file parts keep raw text), else `null`. */
export function multipartPairsOf(
  contentType: string | undefined,
  body: string,
): readonly (readonly [string, string])[] | null {
  const env = decodeMultipartEnvelope(contentType, body)
  if (env === null || env.boundarySource !== 'header') return null
  return env.parts.flatMap(p => (p.name === null ? [] : [[p.name, p.rawBody] as const]))
}

/** Ordered fields folded into one record: a field sent more than once keeps every value, in order. */
export function foldPairs(
  pairs: readonly (readonly [string, string])[],
): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {}
  for (const [k, v] of pairs) {
    const prev = out[k]
    out[k] = prev === undefined ? v : [...(Array.isArray(prev) ? prev : [prev]), v]
  }
  return out
}
