/**
 * PGI M4 (R3-05 confirmation kernel): lossless multi-codec wire value planes. Every value one exchange carries, on the
 * request side (path segments, query, request headers, cookies, body, decoded operation args) and the response side
 * (response headers, `Set-Cookie` pairs, body), read through the ONE shared codec per format:
 *  - JSON through `parseWireJsonText` (explicit-stack walk: no depth ceiling, exact numerals kept);
 *  - HTML through `htmlWireValues` (every attribute, text node, raw-text body and comment: zero attribute allowlist),
 *    plus the JSON leaves of any raw-text body that is a JSON document (`<script type="application/json">`);
 *  - query / `application/x-www-form-urlencoded` through the decoded parameter plane;
 *  - declared `text/csv` / `text/tab-separated-values` through the strict RFC 4180 `parseDelimitedTable` (header cells
 *    read as `key`s, data cells as `value`s; a table that does not parse is one opaque value);
 *  - every other body (Flight, XML, multipart, SSE) through `extractWireLeafSet`; an undecodable body is one value.
 *
 * Fail closed: a side whose values cannot all be read (a cut, lossy or unobserved body, a truncated HTML document, a
 * repeated JSON / query / form key, a malformed percent escape) seals `blind`. A blind side still lists what it could
 * read, for veto haystacks only: a reader never credits a value's absence from, or an exact reading of, a blind side.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
  type DecodedParamPlaneParse,
} from '../../core/http/decoded-param-plane.ts'
import { parseDelimitedTable } from '../../core/http/csv-wire-codec.ts'
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import {
  htmlWireValues,
  setCookieAttributes,
  setCookieLines,
} from '../../core/http/html-wire-codec.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type {
  FactCustodyView,
  SealedRequestBody,
  SealedResponseBody,
} from '../evidence-view/custody-view.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { decodeComponentOrNull, extractWireLeafSet } from '../wire-leaves.ts'

/** Where on an exchange a value rode. */
export type WirePlane =
  | 'path'
  | 'query'
  | 'request_header'
  | 'cookie'
  | 'request_body'
  | 'response_header'
  | 'set_cookie'
  | 'response_body'

/**
 * `value`: a decoded wire value; `key`: a field name (query / form / JSON object key); `raw`: undecoded source text (a
 * whole body or header line), the lossless backstop for values no decoder isolates (a JSON key holding a handle).
 */
export type WireValueRole = 'value' | 'key' | 'raw'

/** One value at one coordinate: `key` is the path segment index, query / header / cookie name, or body field path. */
export interface WirePlaneValue {
  readonly plane: WirePlane
  readonly key: string
  readonly role: WireValueRole
  readonly value: string
  /**
   * HTML attribute values only: the start-tag ordinal of the attribute's element (`htmlWireValues` `tag`), so a
   * reader can group the attributes one element carries. Absent on every other value.
   */
  readonly htmlTag?: number
}

/** Why a side's values are not wholly read. */
export type WirePlaneBlindCause =
  | 'body_lossy'
  | 'body_unobserved'
  | 'body_undecodable'
  | 'html_truncated'
  | 'json_duplicate_key'
  | 'param_duplicate_key'
  | 'percent_malformed'

/** One side of an exchange: every value (`complete`), or what could be read of a side that is not whole (`blind`). */
export type WireSidePlanes =
  | { readonly kind: 'complete'; readonly values: readonly WirePlaneValue[] }
  | {
      readonly kind: 'blind'
      readonly cause: WirePlaneBlindCause
      readonly values: readonly WirePlaneValue[]
    }

/** Both sides of one exchange, as the sealed custody view shows them. */
export interface ExchangeValuePlanes {
  readonly request: WireSidePlanes
  readonly response: WireSidePlanes
}

/** The body codec a response's declared media type names (`readbackUnsound`'s JSON-anchor / HTML-readback check). */
export type WireMediaCodec = 'json' | 'html' | 'form' | 'other'

/** One side under construction: values in wire order and the first blind cause met. */
interface Side {
  readonly values: WirePlaneValue[]
  /** The response-body values already listed, per role (`null`: every repeat is listed at its own coordinate). */
  readonly listed: { readonly key: Set<string>; readonly value: Set<string> } | null
  blind: WirePlaneBlindCause | null
}

function pushValue(s: Side, v: WirePlaneValue): void {
  if (v.value.length === 0) return
  if (s.listed !== null && v.plane === 'response_body' && v.role !== 'raw') {
    if (s.listed[v.role].has(v.value)) return
    s.listed[v.role].add(v.value)
  }
  s.values.push(v)
}
const push = (s: Side, plane: WirePlane, key: string, role: WireValueRole, value: string): void =>
  pushValue(s, { plane, key, role, value })
const markBlind = (s: Side, cause: WirePlaneBlindCause): void => {
  s.blind ??= cause
}
const sealSide = (s: Side): WireSidePlanes =>
  s.blind === null
    ? { kind: 'complete', values: s.values }
    : { kind: 'blind', cause: s.blind, values: s.values }

const mediaTypeOf = (contentType: string): string =>
  contentType.split(';', 1)[0]!.trim().toLowerCase()

/** The body codec one wire body is read through (`delimited`: an RFC 4180 table). */
type BodyCodec = WireMediaCodec | 'delimited'

/** The exact media types a body codec is dispatched on (`+json` suffixes reach the JSON codec by suffix, not here). */
// @syntactic-regex: RFC 6838 registered media-type tokens of the dispatched codecs (wire grammar, no vocabulary).
const CODEC_OF_MEDIA_TYPE: ReadonlyMap<string, Exclude<BodyCodec, 'other'>> = new Map([
  ['application/json', 'json'],
  ['text/html', 'html'],
  ['application/xhtml+xml', 'html'],
  ['application/x-www-form-urlencoded', 'form'],
  ['text/csv', 'delimited'],
  ['text/tab-separated-values', 'delimited'],
])

function bodyCodecOf(contentType: string): BodyCodec {
  const m = mediaTypeOf(contentType)
  return CODEC_OF_MEDIA_TYPE.get(m) ?? (m.endsWith('+json') ? 'json' : 'other')
}

function mediaCodecOf(contentType: string): WireMediaCodec {
  const codec = bodyCodecOf(contentType)
  return codec === 'delimited' ? 'other' : codec
}

/** The body codec `f`'s response `content-type` declares. */
export const responseMediaCodec = (f: FactExchange): WireMediaCodec =>
  mediaCodecOf(f.responseHeaders['content-type'] ?? '')

/** RFC 6901 pointer segment (`~` -> `~0`, `/` -> `~1`). */
const pointerSegment = (k: string): string => k.replaceAll('~', '~0').replaceAll('/', '~1')

/**
 * Every object key and scalar of a decoded JSON value, keyed by RFC 6901 pointer under `prefix`. Explicit stack (wire
 * nesting costs heap, never native stack); a numeral whose double reading loses wire digits keeps its wire spelling.
 */
function jsonValues(
  s: Side,
  plane: WirePlane,
  root: unknown,
  prefix: string,
  exactNumerals: ReadonlyMap<string, string>,
): void {
  const stack: [string, unknown][] = [['', root]]
  for (let next = stack.pop(); next !== undefined; next = stack.pop()) {
    const [pointer, v] = next
    if (Array.isArray(v)) {
      for (let i = v.length - 1; i >= 0; i -= 1) stack.push([`${pointer}/${i}`, v[i]])
    } else if (v !== null && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) {
        const at = `${pointer}/${pointerSegment(k)}`
        push(s, plane, `${prefix}${at}`, 'key', k)
        stack.push([at, x])
      }
    } else if (typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean') {
      push(s, plane, `${prefix}${pointer}`, 'value', exactNumerals.get(pointer) ?? String(v))
    }
  }
}

const NO_EXACT_NUMERALS: ReadonlyMap<string, string> = new Map()

/** A JSON document's values; `false` when `text` is not a JSON document at all. */
function jsonDocumentValues(s: Side, plane: WirePlane, text: string, prefix: string): boolean {
  const doc = parseWireJsonText(text)
  switch (doc.kind) {
    case 'unique':
      jsonValues(s, plane, doc.value, prefix, doc.exactNumerals)
      return true
    case 'duplicate_key':
      markBlind(s, 'json_duplicate_key')
      jsonValues(s, plane, doc.firstWins, prefix, NO_EXACT_NUMERALS)
      jsonValues(s, plane, doc.lastWins, prefix, NO_EXACT_NUMERALS)
      return true
    case 'invalid_or_truncated':
      return false
    default: {
      const unhandled: never = doc
      throw new TypeError(`unhandled wire JSON reading ${JSON.stringify(unhandled)}`)
    }
  }
}

/** Every parameter of a decoded query / form plane (name as a `key`, value as a `value`, both at the name). */
function paramValues(
  s: Side,
  plane: WirePlane,
  prefix: string,
  parsed: DecodedParamPlaneParse,
): void {
  if (parsed.kind === 'malformed_percent_encoding') {
    markBlind(s, 'percent_malformed')
    push(s, plane, prefix, 'raw', parsed.rawSegment)
    return
  }
  if (parsed.kind === 'ambiguous_duplicate_key') markBlind(s, 'param_duplicate_key')
  for (const [k, v] of parsed.entries) {
    push(s, plane, `${prefix}${k}`, 'key', k)
    push(s, plane, `${prefix}${k}`, 'value', v)
  }
}

/** A raw HTML value's readings: verbatim, the one-pass browser decode, and the veto-direction two-pass decode. */
const htmlReadings = (raw: string): readonly string[] => [
  ...new Set([raw, decodeHtmlCharRefs(raw, 'attribute'), decodeHtmlCharRefs(raw, 'text')]),
]

/**
 * HTML form controls whose `name` attribute is a field name (WHATWG HTML §4.10.19.1 form-associated, submittable
 * elements): it reads as a `key`, exactly like the query / form / JSON field name it submits as (PGI W1.5 b2 R5).
 */
// @syntactic-regex: WHATWG HTML submittable form-control element names (markup syntax, not app vocabulary).
const FORM_CONTROL_ELEMENTS: ReadonlySet<string> = new Set([
  'input',
  'select',
  'textarea',
  'button',
])

function htmlValues(s: Side, plane: WirePlane, text: string): void {
  const doc = htmlWireValues(text)
  if (doc.truncated) markBlind(s, 'html_truncated')
  // Raw values whose every reading is listed. `s.listed` cannot say so: a JSON leaf is listed without its readings.
  const read = s.listed === null ? null : { key: new Set<string>(), value: new Set<string>() }
  for (const v of doc.values) {
    const role =
      v.kind === 'attribute' && v.name === 'name' && FORM_CONTROL_ELEMENTS.has(v.element)
        ? 'key'
        : 'value'
    const json = v.kind === 'rawText' && startsJsonDocument(v.raw)
    // A raw value is read once, unless it is a JSON document with leaves of its own.
    if (!json && read?.[role].has(v.raw)) continue
    read?.[role].add(v.raw)
    const key =
      v.kind === 'attribute'
        ? `html:${v.element}@${v.name}`
        : v.kind === 'rawText'
          ? `html:${v.element}`
          : `html:#${v.kind}`
    // No `&`, no character reference: every reading is the raw value itself.
    for (const reading of v.raw.includes('&') ? htmlReadings(v.raw) : [v.raw])
      if (v.kind !== 'attribute') push(s, plane, key, role, reading)
      else pushValue(s, { plane, key, role, value: reading, htmlTag: v.tag })
    if (json) jsonDocumentValues(s, plane, v.raw, key)
  }
}

const isJsonWhitespace = (c: string): boolean => c === ' ' || c === '\t' || c === '\n' || c === '\r'
function startsJsonDocument(text: string): boolean {
  for (const c of text) if (!isJsonWhitespace(c)) return c === '{' || c === '['
  return false
}

/** Every value of one complete wire body, by its declared codec (JSON also sniffed). */
function bodyValues(s: Side, plane: WirePlane, text: string, contentType: string): void {
  if (text.length === 0) return
  push(s, plane, '', 'raw', text)
  const codec = bodyCodecOf(contentType)
  if (codec === 'html') return htmlValues(s, plane, text)
  if (codec === 'form') return paramValues(s, plane, 'form:', parseDecodedFormUrlEncodedPlane(text))
  if (codec === 'delimited') return delimitedValues(s, plane, text, contentType)
  if ((codec === 'json' || startsJsonDocument(text)) && jsonDocumentValues(s, plane, text, 'json:'))
    return
  if (codec === 'json') return markBlind(s, 'body_undecodable')
  const set = extractWireLeafSet({ body: text, contentType })
  if (set.truncated) markBlind(s, 'body_undecodable')
  if (set.bodyFormat === 'opaque') push(s, plane, '', 'value', text)
  for (const leaf of set.leaves) {
    push(s, plane, leaf.path, 'key', leaf.key)
    push(s, plane, leaf.path, 'value', leaf.value)
  }
}

/** A declared delimited table: header cells as `key`s, data cells as `value`s; a table that does not parse is opaque. */
function delimitedValues(s: Side, plane: WirePlane, text: string, contentType: string): void {
  const table = parseDelimitedTable(contentType, text)
  if (table === null) return push(s, plane, '', 'value', text)
  for (const [i, name] of table.header.entries()) push(s, plane, `csv:/0/${i}`, 'key', name)
  for (const [r, row] of table.rows.entries())
    for (const [i, cell] of row.entries())
      push(s, plane, `csv:/${r + 1}/${pointerSegment(table.header[i]!)}`, 'value', cell)
}

function sealedBodyValues(
  s: Side,
  plane: WirePlane,
  body: SealedRequestBody | SealedResponseBody,
  contentType: string,
): void {
  switch (body.kind) {
    case 'wire':
      return bodyValues(s, plane, body.text, contentType)
    case 'none':
      return
    case 'lossy':
      return markBlind(s, 'body_lossy')
    case 'unobserved':
      return markBlind(s, 'body_unobserved')
    default: {
      const unhandled: never = body
      throw new TypeError(`unhandled sealed body ${JSON.stringify(unhandled)}`)
    }
  }
}

/** `scheme token68` / `scheme params` header values also read past the scheme (RFC 9110 §11.4 credentials). */
function headerReadings(value: string): readonly string[] {
  const space = value.indexOf(' ')
  return space < 0 ? [value] : [value, value.slice(space + 1).trim()]
}

function requestSide(view: FactCustodyView, f: FactExchange): WireSidePlanes {
  const s: Side = { values: [], listed: null, blind: null }
  const q = f.pathAndQuery.indexOf('?')
  const path = q < 0 ? f.pathAndQuery : f.pathAndQuery.slice(0, q)
  for (const [i, seg] of path.split('/').entries()) {
    const decoded = decodeComponentOrNull(seg)
    if (decoded === null) markBlind(s, 'percent_malformed')
    for (const reading of new Set([seg, decoded ?? seg])) push(s, 'path', `${i}`, 'value', reading)
  }
  if (q >= 0) paramValues(s, 'query', '', parseDecodedQueryPlane(f.pathAndQuery.slice(q + 1)))
  // Ordered header entries only (no keyed read off the folded map): a folded repeat (`a, b`) names no codec.
  let contentType = ''
  for (const [name, value] of Object.entries(f.requestHeaders)) {
    if (name === 'content-type') contentType = value
    if (name !== 'cookie') {
      for (const reading of headerReadings(value)) push(s, 'request_header', name, 'value', reading)
      continue
    }
    for (const pair of value.split(';')) {
      const eq = pair.indexOf('=')
      if (eq < 0) push(s, 'cookie', '', 'value', pair.trim())
      else push(s, 'cookie', pair.slice(0, eq).trim(), 'value', pair.slice(eq + 1).trim())
    }
  }
  sealedBodyValues(s, 'request_body', view.requestPayload(f), contentType)
  jsonValues(s, 'request_body', f.args, 'args:', NO_EXACT_NUMERALS)
  return sealSide(s)
}

function responseSide(
  view: FactCustodyView,
  f: FactExchange,
  listed: Side['listed'],
): WireSidePlanes {
  const s: Side = { values: [], listed, blind: null }
  for (const [name, value] of Object.entries(f.responseHeaders)) {
    push(s, 'response_header', name, 'raw', value)
    if (name !== 'set-cookie') {
      for (const reading of headerReadings(value))
        push(s, 'response_header', name, 'value', reading)
      continue
    }
    for (const line of setCookieLines(value)) {
      const cookie = setCookieAttributes(line)
      if (cookie === null) continue
      push(s, 'set_cookie', cookie.name, 'value', cookie.value)
      // PGI W1.5 b2 R5: attribute values (`Path`, `Domain`, ...) stay decoded values once raw text leaves the hay.
      for (const [attr, attrValue] of cookie.attributeList)
        push(s, 'response_header', `set-cookie:${attr}`, 'value', attrValue)
    }
  }
  const contentType = f.responseHeaders['content-type'] ?? ''
  sealedBodyValues(s, 'response_body', view.responsePayload(f), contentType)
  return sealSide(s)
}

/** `f`'s request value plane alone (`exchangeValuePlanes`' `request`): never decodes the response body. */
export const requestValuePlane = (view: FactCustodyView, f: FactExchange): WireSidePlanes =>
  requestSide(view, f)

/** Both value planes of `f` as the sealed custody `view` shows its request and response. */
export function exchangeValuePlanes(view: FactCustodyView, f: FactExchange): ExchangeValuePlanes {
  return { request: requestSide(view, f), response: responseSide(view, f, null) }
}

/**
 * `exchangeValuePlanes` for a reader that asks only whether some value is carried, never how often or at which
 * coordinate: a value the response body repeats (a class, a label, an id) is listed at its first coordinate alone.
 */
export function distinctValuePlanes(view: FactCustodyView, f: FactExchange): ExchangeValuePlanes {
  const listed = { key: new Set<string>(), value: new Set<string>() }
  return { request: requestSide(view, f), response: responseSide(view, f, listed) }
}
