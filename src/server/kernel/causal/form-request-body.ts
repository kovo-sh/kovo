/**
 * Probe request-body codecs of the small-domain transition intent (`layer: kernel` k2; pure, sync, zero-I/O,
 * zero-regex, zero-wordlist).
 *
 * A probe body is read through the codec its sealed `content-type` declares: `application/x-www-form-urlencoded`
 * (through the one kernel `decodeUrlencodedPlane`, WHATWG `+` reading), `multipart/form-data` with an explicit
 * `boundary` (framed by the shared multipart decoder under `strictMultipartEnvelope`; text parts only), or JSON (every other media type, the pre-existing reading). A form field is read only
 * when the body carries its exact name exactly once: a repeated name (`status=open&status=closed`) or a name another
 * key spells in a different ASCII case is `field_repeated` (servers disagree on which copy, or which spelling, they
 * bind), never first-wins / last-wins. A malformed body (a bad `%` escape, an unterminated multipart, a part without a
 * single quoted `form-data` name, a file / non-text part at the field) is `body_undecodable`.
 */
import type { MultipartPart } from '../../protocol/codecs/multipart-envelope.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { strictHeaderValue, strictMultipartEnvelope } from '../support/object-address-planes.ts'

/** The codec a probe's sealed `content-type` names (`null` from `probeBodyCodecOf`: a form media type unread). */
export type ProbeBodyCodec =
  | { readonly kind: 'json' }
  | { readonly kind: 'form_urlencoded' }
  | { readonly kind: 'multipart_form'; readonly boundary: string }

export type FormBodyCodec = Exclude<ProbeBodyCodec, { readonly kind: 'json' }>

export type FormFieldRead =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: 'body_undecodable' | 'field_absent' | 'field_repeated' }

function asciiLower(s: string): string {
  let out = ''
  for (const c of s) out += c >= 'A' && c <= 'Z' ? String.fromCharCode(c.charCodeAt(0) + 32) : c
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
  const { item: essence, params } = strictHeaderValue(contentType)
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

/** One part's `form-data` name and text (`undefined`: malformed; `null` value: a file / non-text part). */
function multipartPair(part: MultipartPart): FormPair | undefined {
  let name: string | undefined
  let text = true
  for (const line of part.rawHeaders.split('\r\n')) {
    const colon = line.indexOf(':')
    if (colon <= 0 || line.startsWith(' ') || line.startsWith('\t')) return undefined
    const header = asciiLower(line.slice(0, colon))
    const { item, params } = strictHeaderValue(line.slice(colon + 1))
    if (header === 'content-disposition') {
      const declared = params?.get('name')
      if (name !== undefined || item !== 'form-data' || params === null) return undefined
      if (declared === undefined || declared.includes('%')) return undefined
      name = declared
      if (params.has('filename') || params.has('filename*')) text = false
    } else if (header === 'content-type') {
      if (item !== 'text/plain') text = false
    } else if (header === 'content-transfer-encoding') text = false
  }
  // The shared decoder must read the same name: a spelling the two grammars read apart is ambiguous.
  if (name === undefined || name !== part.name) return undefined
  return [name, text ? part.rawBody : null]
}

/** Every part of a `multipart/form-data` body (`null`: not one whole, closed, CRLF-delimited body). */
function multipartPairs(text: string, boundary: string): readonly FormPair[] | null {
  const pairs = strictMultipartEnvelope(boundary, text)?.parts.map(multipartPair)
  return pairs?.every(p => p !== undefined) ? pairs : null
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
