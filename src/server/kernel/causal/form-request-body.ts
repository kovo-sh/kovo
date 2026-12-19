/**
 * Probe request-body codecs of the small-domain transition intent (`layer: kernel` k2; pure, sync, zero-I/O,
 * zero-regex, zero-wordlist).
 *
 * A probe body is read through the codec its sealed `content-type` declares: `application/x-www-form-urlencoded`
 * (through the one kernel `decodeUrlencodedPlane`, WHATWG `+` reading), `multipart/form-data` with an explicit
 * `boundary` (text parts only), or JSON (every other media type, the pre-existing reading). A form field is read only
 * when the body carries its exact name exactly once: a repeated name (`status=open&status=closed`) or a name another
 * key spells in a different ASCII case is `field_repeated` (servers disagree on which copy, or which spelling, they
 * bind), never first-wins / last-wins. A malformed body (a bad `%` escape, an unterminated multipart, a part without a
 * single quoted `form-data` name, a file / non-text part at the field) is `body_undecodable`.
 */
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'

/** The codec a probe's sealed `content-type` names (`null` from `probeBodyCodecOf`: a form media type unread). */
export type ProbeBodyCodec =
  | { readonly kind: 'json' }
  | { readonly kind: 'form_urlencoded' }
  | { readonly kind: 'multipart_form'; readonly boundary: string }

export type FormBodyCodec = Exclude<ProbeBodyCodec, { readonly kind: 'json' }>

export type FormFieldRead =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: 'body_undecodable' | 'field_absent' | 'field_repeated' }

const isWs = (c: string | undefined): boolean => c === ' ' || c === '\t'
function asciiLower(s: string): string {
  let out = ''
  for (const c of s) out += c >= 'A' && c <= 'Z' ? String.fromCharCode(c.charCodeAt(0) + 32) : c
  return out
}
const trimWs = (s: string): string => {
  let a = 0
  let b = s.length
  while (a < b && isWs(s[a])) a++
  while (b > a && isWs(s[b - 1])) b--
  return s.slice(a, b)
}

/** `;`-separated `name=value` parameters (quoted or token values, no escapes); `null` when malformed or repeated. */
function mediaParams(text: string): ReadonlyMap<string, string> | null {
  const out = new Map<string, string>()
  let i = 0
  const n = text.length
  while (i < n) {
    while (isWs(text[i])) i++
    if (i >= n) break
    if (text[i] !== ';') return null
    i++
    while (isWs(text[i])) i++
    const eq = text.indexOf('=', i)
    if (eq < 0) return null
    const name = asciiLower(trimWs(text.slice(i, eq)))
    if (name.length === 0 || name.includes(';') || name.includes('"') || out.has(name)) return null
    i = eq + 1
    let value: string
    if (text[i] === '"') {
      const close = text.indexOf('"', i + 1)
      if (close < 0) return null
      value = text.slice(i + 1, close)
      if (value.includes('\\')) return null
      i = close + 1
    } else {
      const semi = text.indexOf(';', i)
      const end = semi < 0 ? n : semi
      value = trimWs(text.slice(i, end))
      if (value.includes('"')) return null
      i = end
    }
    out.set(name, value)
  }
  return out
}

/** RFC 2046 boundary: 1-70 characters, never a line break. */
const boundaryOk = (b: string): boolean =>
  b.length >= 1 && b.length <= 70 && !b.includes('\r') && !b.includes('\n')

/**
 * The codec a probe's single sealed `content-type` value names (`''`: none sent, read as JSON). A form media type
 * whose parameters are malformed, or a multipart without exactly one usable `boundary`, is `null` (unread).
 */
export function probeBodyCodecOf(contentType: string): ProbeBodyCodec | null {
  const semi = contentType.indexOf(';')
  const essence = asciiLower(trimWs(semi < 0 ? contentType : contentType.slice(0, semi)))
  const params = semi < 0 ? new Map<string, string>() : mediaParams(contentType.slice(semi))
  if (essence === 'application/x-www-form-urlencoded')
    return params === null ? null : { kind: 'form_urlencoded' }
  if (essence === 'multipart/form-data') {
    const boundary = params?.get('boundary')
    return boundary === undefined || !boundaryOk(boundary)
      ? null
      : { kind: 'multipart_form', boundary }
  }
  return { kind: 'json' }
}

/** One decoded form field (`null` value: a part this codec never reads as text). */
type FormPair = readonly [name: string, value: string | null]

/** The `form-data` name of one part's header block (`undefined`: malformed; `null` value: a file / non-text part). */
function multipartPart(headers: string, value: string): FormPair | undefined {
  let name: string | undefined
  let text = true
  let disposition = 0
  for (const line of headers.length === 0 ? [] : headers.split('\r\n')) {
    const colon = line.indexOf(':')
    if (colon <= 0 || isWs(line[0])) return undefined
    const header = asciiLower(line.slice(0, colon))
    const raw = trimWs(line.slice(colon + 1))
    if (header === 'content-disposition') {
      disposition++
      const semi = raw.indexOf(';')
      if (semi < 0 || asciiLower(trimWs(raw.slice(0, semi))) !== 'form-data') return undefined
      const params = mediaParams(raw.slice(semi))
      const declared = params?.get('name')
      if (params === null || declared === undefined || declared.includes('%')) return undefined
      name = declared
      if (params.has('filename') || params.has('filename*')) text = false
    } else if (header === 'content-type') {
      const semi = raw.indexOf(';')
      if (asciiLower(trimWs(semi < 0 ? raw : raw.slice(0, semi))) !== 'text/plain') text = false
    } else if (header === 'content-transfer-encoding') text = false
  }
  if (disposition !== 1 || name === undefined) return undefined
  return [name, text ? value : null]
}

/** Every part of a `multipart/form-data` body (`null`: not one whole, closed, CRLF-delimited body). */
function multipartPairs(text: string, boundary: string): readonly FormPair[] | null {
  const delimiter = `--${boundary}`
  const first = text.indexOf(delimiter)
  if (first < 0 || (first > 0 && !text.startsWith('\r\n', first - 2))) return null
  const pairs: FormPair[] = []
  let at = first + delimiter.length
  for (;;) {
    if (text.startsWith('--', at)) return pairs // the close delimiter (any epilogue is ignored)
    if (!text.startsWith('\r\n', at)) return null
    const start = at + 2
    const next = text.indexOf(`\r\n${delimiter}`, start)
    if (next < 0) return null
    const part = text.slice(start, next)
    const split = part.startsWith('\r\n') ? 0 : part.indexOf('\r\n\r\n')
    if (split < 0) return null
    const pair = multipartPart(part.slice(0, split), part.slice(split + (split === 0 ? 2 : 4)))
    if (pair === undefined) return null
    pairs.push(pair)
    at = next + 2 + delimiter.length
  }
}

/** The pairs a form body decodes to (`null`: undecodable). */
function formPairs(codec: FormBodyCodec, text: string): readonly FormPair[] | null {
  switch (codec.kind) {
    case 'form_urlencoded': {
      const plane = decodeUrlencodedPlane(text, 'form')
      return plane.kind === 'pairs' ? plane.pairs : null
    }
    case 'multipart_form':
      return multipartPairs(text, codec.boundary)
    default: {
      const unreachable: never = codec
      throw new TypeError(`unknown form body codec ${JSON.stringify(unreachable)}`)
    }
  }
}

/** The single value a form body carries for exactly `name` (module doc: repeated or case-variant keys fail closed). */
export function readFormBodyField(codec: FormBodyCodec, text: string, name: string): FormFieldRead {
  const pairs = formPairs(codec, text)
  if (pairs === null) return { ok: false, reason: 'body_undecodable' }
  const folded = asciiLower(name)
  const hits = pairs.filter(([k]) => asciiLower(k) === folded)
  const [only] = hits
  if (only === undefined) return { ok: false, reason: 'field_absent' }
  if (hits.length > 1 || only[0] !== name) return { ok: false, reason: 'field_repeated' }
  return only[1] === null ? { ok: false, reason: 'body_undecodable' } : { ok: true, value: only[1] }
}
