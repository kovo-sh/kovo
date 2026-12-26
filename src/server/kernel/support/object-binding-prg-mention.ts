/**
 * OB-R7-1: the wire readings `freshPrgMint` (`object-binding-controls.ts`) uses to decide whether an exchange already
 * names a PRG create's id (pure k2 support leaf; veto polarity: a reading it cannot make counts as a mention).
 *
 *   - `stripOriginAuthority`: the exchange's own origin authority (`127.0.0.1:4417`) is the server's address, never an
 *     object handle, so it is blanked before a whole-token read (a small id `1` is a token of `127.0.0.1`).
 *   - `requestRawMentionsId` / `clientSentMentionsId` (OB R8: a 3-state {@link RequestMention}): a request names the id
 *     in a decoded address slot (`mentioned`), provably does not (`absent`), or cannot be read (`unreadable`). A
 *     declared form TEXT body the slot decoder does not model (a multipart envelope of text parts, a repeated form key)
 *     no longer makes the WHOLE request undecidable: its target and headers keep their slot reading and each text leaf
 *     the server decodes from the body (`extractVerifiedFormTextLeaves`: a part value JSON-decoded out of a live part
 *     list, never its escaped wrapper) is read as whole tokens, raw and under every one-layer ASCII decoding. Any other
 *     undecidable body (an undeclared
 *     or non-form media type, a multipart part declaring a non-text media type, a `_charset_` field, a JSON gap) reads
 *     `unreadable`. A body token, a repeated header, a lossy body, nested escapes, a transfer-encoded part, a NUL byte
 *     or a digest-only (hashed, never read) upload reads `unreadable`, never `mentioned`: a veto caller (`!== 'absent'`)
 *     and an exemption caller (`=== 'mentioned'`) both fail closed on it.
 *   - `locationReissuesId`: a `Location` names the id other than as a verbatim echo of one of its own request's query
 *     parameters (a login redirect forwarding `?next=/en/123/notes/2/` reissues nothing; a server-injected id does).
 *     The query is read losslessly (raw, echoed values blanked), never only through a pair or form parser.
 *   - `refAddresses`: a served URI reference addresses the id. Only an `&` in the reference's PATH (a character
 *     reference that can respell a separator or the id) widens the reading, to every one-layer decoding; an `&` in the
 *     query never changes which path the reference names. A reference whose decoded path still carries `&` (a named
 *     reference outside the decoder) keeps the substring reading.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { decodeRecordedBody } from '../../core/http/body-observation.ts'
import {
  parseDecodedFormUrlEncodedPlane,
  parseDecodedQueryPlane,
} from '../../core/http/decoded-param-plane.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { bodyPresence, observedBodyText } from './body-presence.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { carriesToken } from './carries-token.ts'
import { extractRequestAddressSurface } from './object-address.ts'
import type { AddressSlot } from './object-address-planes.ts'
import type { BindingExchange } from './object-binding-types.ts'
import { asciiDecodings } from './tenancy-wire-primitives.ts'

const isHostChar = (ch: string | undefined): boolean =>
  ch !== undefined &&
  ((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch === '.' || ch === '-')

/**
 * `text` lower-cased with every whole occurrence of `x`'s host-recorded origin authority (`host[:port]`) blanked to one
 * space. An occurrence glued to another host character or followed by `:` (another port) is kept; an unparseable
 * origin strips nothing.
 */
export function stripOriginAuthority(text: string, x: BindingExchange): string {
  const hay = text.toLowerCase()
  const host = URL.parse(x.origin)?.host ?? ''
  if (host === '') return hay
  let out = ''
  let from = 0
  for (let at = hay.indexOf(host); at >= 0; at = hay.indexOf(host, at + 1)) {
    const end = at + host.length
    if (at < from || isHostChar(hay[at - 1]) || isHostChar(hay[end]) || hay[end] === ':') continue
    out += `${hay.slice(from, at)} `
    from = end
  }
  return out + hay.slice(from)
}

/**
 * OB R8: what a request says about an id. `mentioned`: a decoded address slot names it. `absent`: every plane was read
 * and none does. `unreadable`: some plane could not be read as slots (a body token, a repeated header, a lossy or
 * escape-nested body). A veto reads `!== 'absent'`, an exemption `=== 'mentioned'`: both fail closed on `unreadable`.
 */
export type RequestMention = 'mentioned' | 'absent' | 'unreadable'

/**
 * One verified form TEXT leaf the slot decoder could not read, as whole tokens of its raw and every one-layer decoded
 * spelling, read through the one body primitive (`bodyPresence`: a digest-only or lossy leaf, e.g. a NUL byte, is
 * `unreadable`). Never `mentioned`: a body token is not a decoded slot, so it vetoes but never exempts.
 */
function bodyTokenMention(leaf: string, x: BindingExchange, id: string): 'absent' | 'unreadable' {
  const tokens = (text: string, key: string): boolean => {
    const decoded = asciiDecodings(text)
    return (
      decoded === null ||
      [text, ...decoded].some(t => carriesToken(stripOriginAuthority(t, x), key))
    )
  }
  return bodyPresence(decodeRecordedBody(leaf), id, tokens) === 'absent' ? 'absent' : 'unreadable'
}

function slotMention(
  x: BindingExchange,
  id: string,
  admit: (s: AddressSlot) => boolean,
): RequestMention {
  const req = x.request
  const key = id.toLowerCase()
  const named = (slots: readonly AddressSlot[]) => slots.some(s => s.folded === key && admit(s))
  const surface = extractRequestAddressSurface(req)
  if (surface.kind !== 'undecidable') return named(surface.slots) ? 'mentioned' : 'absent'
  if (req.headers.kind === 'duplicate_key' || typeof req.body !== 'string') return 'unreadable'
  const bare = extractRequestAddressSurface({ ...req, body: null })
  if (bare.kind === 'undecidable') return 'unreadable'
  if (named(bare.slots)) return 'mentioned'
  // The recorded body as a whole must be observed text (no digest stand-in straddling a leaf edge, no NUL byte).
  if (observedBodyText(decodeRecordedBody(req.body)) === null) return 'unreadable'
  const leaves = extractVerifiedFormTextLeaves(req.headers.entries, req.body)
  if (leaves === null) return 'unreadable'
  return leaves.every(leaf => bodyTokenMention(leaf, x, key) === 'absent') ? 'absent' : 'unreadable'
}

/**
 * OB-R7 P0 59c955bc77: the text leaves a server decodes out of a body whose every byte is declared form TEXT, so a
 * whole ASCII token reading of each leaf ({@link bodyTokenMention}) sees every spelling of an id the server can read in
 * it; `null` (`unreadable`) for any other body. A leaf is what the server reads, never the host's recording wrapper: a
 * live JSON part list is JSON-decoded first, so a control escape (`\n`, `\t`, `\u0007`) whose last character is a
 * letter never glues itself to the id it precedes (the raw wrapper `"\n77"` hid the token `77`).
 *   - `application/x-www-form-urlencoded`: the raw body and every decoded key and value.
 *   - `multipart/form-data` (one declared `boundary`), in the one spelling it was recorded in: the wire envelope when
 *     the declared delimiter (any letter case) occurs in it ({@link wireEnvelopeLeaves}), else a host part record
 *     ({@link hostPartLeaves}). Every part must be declared text.
 * An undeclared or unknown media type, a JSON gap, a part declaring a binary or nested media type, a non-ASCII-compatible
 * charset, a `_charset_` field, an unparsed part head or an envelope no grammar splits exactly can name an id in a
 * spelling no ASCII token reading sees (a binary varint), so it reads `null`, never a token-read `absent`.
 */
function extractVerifiedFormTextLeaves(
  headers: ReadonlyMap<string, string>,
  body: string,
): readonly string[] | null {
  const declared = headers.get('content-type')
  if (declared === undefined) return null
  const media = declared.split(';')[0]!.trim().toLowerCase()
  const params = mediaParams(declared)
  if (params === null || redeclaresCharset(body)) return null
  if (media === 'application/x-www-form-urlencoded') {
    // The one lossless form decoder (`+` a space): a malformed escape (no reading the server must share) is `null`.
    const plane = parseDecodedFormUrlEncodedPlane(body)
    if (!params.every(isTextCharset) || plane.kind === 'malformed_percent_encoding') return null
    return [body, ...plane.entries.flat()]
  }
  if (media !== 'multipart/form-data') return null
  const boundaries = params.filter(([k]) => k === 'boundary')
  if (boundaries.length !== 1 || !params.every(p => p[0] === 'boundary' || isTextCharset(p)))
    return null
  const boundary = boundaries[0]![1]
  return body.toLowerCase().includes(`--${boundary.toLowerCase()}`)
    ? wireEnvelopeLeaves(body, boundary)
    : hostPartLeaves(body)
}

/**
 * A well-formed RFC 7578 envelope (empty preamble, closed) whose every part head is declared text ({@link isTextPart}):
 * per part, its head (raw and with quoted-pairs unescaped: the `name` / `filename` a parser reads) and its content slice
 * (no transfer coding is admitted, so the raw slice is the decoded content). Delimiters are never read as values.
 */
function wireEnvelopeLeaves(body: string, boundary: string): readonly string[] | null {
  const parts = `\r\n${body}`.split(`\r\n--${boundary}`)
  const close = parts.pop()
  if (parts.length < 2 || parts[0] !== '' || (close !== '--' && close !== '--\r\n')) return null
  const leaves: string[] = []
  for (const part of parts.slice(1)) {
    const split = part.indexOf('\r\n\r\n')
    if (!part.startsWith('\r\n') || split <= 2) return null
    const head = part.slice(2, split)
    if (!isTextPart(head)) return null
    leaves.push(head, unquotePairs(head), part.slice(split + 4))
  }
  return leaves
}

/** `text` with every RFC 9110 quoted-pair (`\` + char) read as its char. */
function unquotePairs(text: string): string {
  let out = ''
  for (let i = 0; i < text.length; i++)
    out += text[i] === '\\' && i + 1 < text.length ? text[++i] : text[i]
  return out
}

/** The prove recorder's part head (`prove-wire-body.ts` `multipartObservation`). */
const TRANSCRIPT_HEAD = '--part '
const PART_FIELDS: ReadonlySet<string> = new Set(['name', 'filename', 'contentType', 'value'])

/** One declared-text part of a host part record. `line`: its raw head line (transcript only). */
export interface HostPartField {
  readonly line?: string
  readonly name: string
  readonly filename?: string
  readonly value: string
}

/**
 * The parts of a host part record whose every part is declared text: the prove transcript (`--part name="n"[;
 * filename="f"][; type="t"]` + CRLF + content per part, an untyped part sent with no `Content-Type`: RFC 7578
 * `text/plain`; per part its raw head line, its JSON-decoded `name` / `filename` and its raw content) or the live JSON
 * part list (`live-wire-body.ts` `recordedRequestBody`: `{ name, filename?, contentType?, value }`, an untyped text part
 * sent as `text/plain; charset=utf-8`; per part its JSON-decoded `name`, `filename` and `value`, never the JSON-escaped
 * wrapper). A hashed (`content`) part, any other field, a repeated key or a transcript head line (a value spelling one
 * included) that does not parse reads `null`.
 */
export function hostPartFields(body: string): readonly HostPartField[] | null {
  if (body.startsWith(TRANSCRIPT_HEAD)) {
    const fields: HostPartField[] = []
    for (const seg of `\r\n${body}`.split(`\r\n${TRANSCRIPT_HEAD}`).slice(1)) {
      const eol = seg.indexOf('\r\n')
      const line = eol < 0 ? seg : seg.slice(0, eol)
      const head = transcriptHead(line)
      if (head === null || (head.type !== undefined && !isTextType(head.type))) return null
      const { type: _type, ...named } = head
      fields.push({ line, ...named, value: eol < 0 ? '' : seg.slice(eol + 2) })
    }
    return fields
  }
  const list = jsonReading(body)
  if (!Array.isArray(list) || list.length === 0) return null
  const fields: HostPartField[] = []
  for (const p of list as unknown[]) {
    if (typeof p !== 'object' || p === null || Array.isArray(p)) return null
    const part = p as Record<string, unknown>
    const { name, filename, contentType: type, value } = part
    if (
      !Object.keys(part).every(k => PART_FIELDS.has(k)) ||
      typeof name !== 'string' ||
      typeof value !== 'string' ||
      (filename !== undefined && typeof filename !== 'string') ||
      (type !== undefined && (typeof type !== 'string' || !isTextType(type)))
    )
      return null
    fields.push({ name, ...(filename === undefined ? {} : { filename }), value })
  }
  return fields
}

/** Every leaf of a host part record ({@link hostPartFields}). */
const hostPartLeaves = (body: string): readonly string[] | null =>
  hostPartFields(body)?.flatMap(({ line, name, filename = '', value }) => [
    ...(line === undefined ? [] : [line]),
    ...[name, filename, value],
  ]) ?? null

/**
 * A prove transcript part head (after `--part `) as its JSON-decoded fields, or `null` when the head is not exactly
 * `name=` then optional `filename=` and `type=`, each a JSON string, joined by `; `.
 */
function transcriptHead(
  head: string,
): { readonly name: string; readonly filename?: string; readonly type?: string } | null {
  const fields = new Map<string, unknown>()
  let at = 0
  for (const key of ['name', 'filename', 'type']) {
    if (!head.startsWith(`${key}=`, at)) continue
    const from = at + key.length + 1
    let end = from + 1
    while (head[from] === '"' && end < head.length && head[end] !== '"')
      end += head[end] === '\\' ? 2 : 1
    if (head[from] !== '"' || end >= head.length) return null
    const value = jsonReading(head.slice(from, end + 1))
    if (typeof value !== 'string') return null
    fields.set(key, value)
    at = end + 1
    if (at < head.length && !head.startsWith('; ', at)) return null
    if (at < head.length) at += 2
  }
  const name = fields.get('name')
  if (at !== head.length || typeof name !== 'string') return null
  const filename = fields.get('filename') as string | undefined
  const type = fields.get('type') as string | undefined
  return {
    name,
    ...(filename === undefined ? {} : { filename }),
    ...(type === undefined ? {} : { type }),
  }
}

/**
 * `text` read as one unambiguous JSON document (the lossless wire decoder), or `null`: malformed, truncated or with a
 * repeated key (a second `contentType` a last-wins reader would hide) is never a reading the caller takes as text.
 */
const jsonReading = (text: string): unknown => creditReading(parseWireJsonText(text))?.value ?? null

/** A `text/plain` media type whose every parameter is an ASCII-compatible charset ({@link isTextCharset}). */
function isTextType(value: string): boolean {
  const params = mediaParams(value)
  return (
    value.split(';')[0]!.trim().toLowerCase() === 'text/plain' &&
    params !== null &&
    params.every(isTextCharset)
  )
}

/**
 * A multipart part head declaring its content as text (RFC 7578 §4.4: an untyped part is `text/plain`): only
 * `Content-Disposition` and at most one `text/plain` `Content-Type` with an ASCII-compatible charset. Any other part
 * header (a transfer or content coding), a folded line, or another media type reads as not text.
 */
function isTextPart(head: string): boolean {
  let typed = false
  return head.split('\r\n').every(line => {
    const colon = line.indexOf(':')
    if (colon <= 0 || line[0] === ' ' || line[0] === '\t') return false
    const name = line.slice(0, colon).trim().toLowerCase()
    if (name === 'content-disposition') return true
    if (name !== 'content-type' || typed) return false
    typed = true
    return isTextType(line.slice(colon + 1))
  })
}

/**
 * RFC 7578 §4.6 / HTML form submission: a `_charset_` field declares the charset of every form value and untyped text
 * part, so a body spelling that field name anywhere (raw or under any one-layer ASCII decoding, an undecodable body
 * included) may declare a non-ASCII-compatible charset and is not declared ASCII text.
 */
function redeclaresCharset(body: string): boolean {
  const decoded = asciiDecodings(body)
  return decoded === null || [body, ...decoded].some(t => t.toLowerCase().includes('_charset_'))
}

/** A `charset` parameter spelling ASCII as ASCII (`utf-8`, `us-ascii`): every ASCII id token reads verbatim. */
const isTextCharset = ([k, v]: readonly [string, string]): boolean =>
  k === 'charset' && (v.toLowerCase() === 'utf-8' || v.toLowerCase() === 'us-ascii')

/** A media type's `;` parameters (names lower-cased, values verbatim, unquoted), or `null` on any unparsed one. */
function mediaParams(value: string): readonly (readonly [string, string])[] | null {
  const out: [string, string][] = []
  for (const raw of value.split(';').slice(1)) {
    const eq = raw.indexOf('=')
    if (eq < 0) return null
    let v = raw.slice(eq + 1).trim()
    if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1)
    if (v === '' || v.includes('"') || v.includes('\\')) return null
    out.push([raw.slice(0, eq).trim().toLowerCase(), v])
  }
  return out
}

/** `x`'s request names `id` in any decoded address slot (an unmodeled body: `unreadable` on a whole body token). */
export const requestRawMentionsId = (x: BindingExchange, id: string): RequestMention =>
  slotMention(x, id, () => true)

/** `x`'s client sent `id` as a value (a query / body slot, never its path or a header; an unmodeled body: a token). */
export const clientSentMentionsId = (x: BindingExchange, id: string): RequestMention =>
  slotMention(x, id, s => s.carrier.plane !== 'path' && s.carrier.plane !== 'header')

/**
 * OB R8: the `Location` value `loc` served to `x` reissues `id`: some whole `id` token of it (raw or under any one-layer
 * ASCII decoding; nested escapes count) is NOT a verbatim echo of one of `x`'s own request query parameters. Every
 * reading outside the query (scheme, authority, path, fragment; raw and resolved) reissues; a query key naming `id`
 * reissues; a query value naming `id` reissues unless `x`'s request sent that exact folded `[key, value]` pair, itself
 * naming `id`, as a plain query slot. OB R8 P0: the whole raw `Location` is read with only such echoed values blanked
 * ({@link blankEchoedValues}), so an id a pair split loses (a split on `=` / `&`) still reissues, and pairs are decoded
 * by the request surface's own lossless query decoder (`+` literal), never the form parser (`+` read as a space).
 * An undecidable request address plane or an unresolvable `Location` reissues (fail closed).
 */
export function locationReissuesId(x: BindingExchange, loc: string, id: string): boolean {
  const key = id.toLowerCase()
  const names = (t: string): boolean => {
    const decoded = asciiDecodings(t)
    return (
      decoded === null || [t, ...decoded].some(d => carriesToken(stripOriginAuthority(d, x), key))
    )
  }
  const raw = loc.trim()
  if (!names(raw)) return false
  const surface = extractRequestAddressSurface(x.request)
  if (surface.kind === 'undecidable') return true
  const base = URL.parse(x.request.target, x.origin)
  const url = base === null ? null : URL.parse(raw, base)
  if (url === null) return true
  const sent = new Set(
    surface.slots.flatMap(s =>
      s.carrier.plane === 'query' && !('filterKey' in s.carrier)
        ? [JSON.stringify([s.carrier.foldedKey, s.folded])]
        : [],
    ),
  )
  // The request's own lossless query decoder (`+` literal), never the form parser: one decoding on both sides.
  const pairs = (query: string) => {
    const plane = parseDecodedQueryPlane(query, { caseFoldKeys: true })
    return plane.kind === 'malformed_percent_encoding' ? null : plane.entries
  }
  const echo = ([k, v]: readonly [string, string]) =>
    names(v) && sent.has(JSON.stringify([k, v.toLowerCase()]))
  const unechoed = blankEchoedValues(raw, key, segment => pairs(segment)?.some(echo) === true)
  if ([unechoed, url.host, url.username, url.password, url.pathname, url.hash].some(names))
    return true
  const resolved = pairs(url.search)
  return resolved === null || resolved.some(p => names(p[0]) || (names(p[1]) && !echo(p)))
}

/**
 * OB R8 P0: the raw `Location` `loc` with the value of every query pair that `echoes` (a verbatim echo of a sent pair)
 * blanked, and every other byte kept, so the whole-token reading of the rest is lossless: never only through a pair
 * parser, which splits on `=` and `&` (and, as a form parser, maps `+` to a space): an id spelling one was lost.
 * A value is blanked only when no id token can straddle its edges ({@link isolatedValue}).
 */
function blankEchoedValues(loc: string, key: string, echoes: (segment: string) => boolean): string {
  const start = pathPart(loc).length
  if (loc[start] !== '?') return loc
  const hash = loc.indexOf('#', start)
  const end = hash < 0 ? loc.length : hash
  let at = start + 1
  const kept = loc
    .slice(at, end)
    .split('&')
    .map(segment => {
      const from = at
      at += segment.length + 1
      const eq = segment.indexOf('=')
      const blank =
        eq >= 0 && echoes(segment) && isolatedValue(loc, from + eq + 1, from + segment.length, key)
      return blank ? segment.slice(0, eq + 1) : segment
    })
  return `${loc.slice(0, start + 1)}${kept.join('&')}${loc.slice(end)}`
}

/**
 * `text.slice(s, e)` (a query value after its `=`) is closed to every id token outside it: `key` spells no query
 * delimiter, and under every one-layer decoding the text is the decoding of its three parts in order, the head still
 * ending `=` and the rest still starting with its raw `&` / `#` (no escape, e.g. `&#97;` or `%26` + `#97;`, consumes
 * a delimiter). So blanking the value can remove no token that reaches outside it.
 */
function isolatedValue(text: string, s: number, e: number, key: string): boolean {
  if (['=', '&', '#'].some(d => key.includes(d))) return false
  const rest = text.slice(e)
  const whole = asciiDecodings(text)
  const head = asciiDecodings(text.slice(0, s))
  const value = asciiDecodings(text.slice(s, e))
  const tail = asciiDecodings(rest)
  if (whole === null || head === null || value === null || tail === null) return false
  return whole.every(
    (w, g) =>
      head[g]!.endsWith('=') &&
      tail[g]!.startsWith(rest.slice(0, 1)) &&
      w === head[g]! + value[g]! + tail[g]!,
  )
}

/** `ref` up to its first `?` or `#` (scheme, authority and path). */
function pathPart(ref: string): string {
  let cut = 0
  while (cut < ref.length && ref[cut] !== '?' && ref[cut] !== '#') cut++
  return ref.slice(0, cut)
}

/** The URI reference `ref` addresses `id` under `addresses` (one reading per possible decoded path; see the header). */
export function refAddresses(ref: string, id: string, addresses: (r: string) => boolean): boolean {
  if (!pathPart(ref).includes('&')) return addresses(ref)
  const decoded = asciiDecodings(ref)
  if (decoded === null) return true
  if (decoded.some(d => pathPart(d).includes('&'))) return carriesCanaryBytes(ref, id)
  return [ref, ...decoded].some(addresses)
}
