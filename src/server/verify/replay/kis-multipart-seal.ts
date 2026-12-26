/**
 * KIS sanitization of a `multipart/*` text body: each part whose field `name` the caller seals is rewritten in place and
 * every other byte (delimiters, part headers, other parts) stays verbatim, so the body decodes on replay exactly as it
 * did live. The one envelope decoder is `protocol/multipart-envelope.ts`; a body it cannot read is reported, never
 * guessed at: the caller withholds it. Pure, idempotent on sealed values, zero I/O.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  decodeMultipartEnvelope,
  multipartBoundaryOf,
  type MultipartEnvelope,
  type MultipartPart,
} from '../../protocol/multipart-envelope.ts'

/** One part's content rewrite (`null`: keep it byte-exact). */
export type MultipartPartSeal = (part: MultipartPart) => string | null

export type MultipartSeal =
  /** Neither declared nor framed as multipart. */
  | { readonly kind: 'not_multipart' }
  | { readonly kind: 'sealed'; readonly text: string }
  /** Declared multipart whose fields no decoder can name: any byte of it may be a credential. */
  | { readonly kind: 'unreadable' }

/** The decoded envelope of `text`; a body cut inside its last part is read as if closed at the cut. */
function envelopeOf(contentType: string | undefined, text: string): MultipartEnvelope | null {
  const whole = decodeMultipartEnvelope(contentType, text)
  if (whole !== null) return whole
  const boundary = multipartBoundaryOf(contentType, text)
  if (boundary === null) return null
  const marker = `--${boundary}`
  const eol = text.includes('\r\n') ? '\r\n' : '\n'
  const closed = decodeMultipartEnvelope(contentType, `${text}${eol}${marker}--`)
  if (closed !== null) return closed
  // Cut inside a part's header block: that part holds no content yet, every part before it is whole.
  const last = text.lastIndexOf(`${eol}${marker}`)
  if (last < 0 || text.includes(`${eol}${eol}`, last)) return null
  return decodeMultipartEnvelope(contentType, `${text.slice(0, last)}${eol}${marker}--`)
}

/** `text` with each part `seal` answers rewritten in place. */
export function sealMultipartBody(
  text: string,
  headers: HeaderBag,
  seal: MultipartPartSeal,
): MultipartSeal {
  const declared = Object.entries(headers ?? {}).find(
    ([name]) => name.trim().toLowerCase() === 'content-type',
  )?.[1]
  const isDeclared = declared?.trim().toLowerCase().startsWith('multipart/') === true
  if (text === '' || (!isDeclared && (declared || !text.startsWith('--'))))
    return { kind: 'not_multipart' }
  const envelope = envelopeOf(declared, text)
  if (envelope === null) return isDeclared ? { kind: 'unreadable' } : { kind: 'not_multipart' }
  let out = ''
  let at = 0
  for (const part of envelope.parts) {
    const head = `${part.rawHeaders}${part.headerSeparator}`
    const start = text.indexOf(`${head}${part.rawBody}`, at) + head.length
    const sealed = seal(part)
    out += text.slice(at, start) + (sealed ?? part.rawBody)
    at = start + part.rawBody.length
  }
  return { kind: 'sealed', text: out + text.slice(at) }
}
