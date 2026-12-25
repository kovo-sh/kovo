/**
 * THE RFC 2046 / RFC 7578 `multipart/form-data` wire serializer (pure, sync, zero I/O): every part's bytes go out
 * verbatim between CRLF delimiters, with an empty preamble and epilogue. Framing the same parts under the same boundary
 * is deterministic, so replacing or appending one part changes only that part's bytes on the wire.
 *
 * Refusals are data (`refused`), never a partial body: the boundary occurs in a part, a part header would be split, or
 * the framed body exceeds the registered `REQUEST_BODY_MAX_BYTES`. The decoder is `protocol/codecs/multipart-envelope.ts`.
 */
import { REQUEST_BODY_MAX_BYTES } from '../budgets/request-body-budget.ts'

/** The RFC 7578 header fields of one part (`filename: ''` is a file input submitted with no file chosen). */
export interface WireMultipartHead {
  readonly name: string
  readonly filename?: string
  /** `null`: the part carries no `Content-Type` line (a plain text field, as browsers send it). */
  readonly contentType: string | null
}

/** One part: its header fields and its exact content (text is sent as UTF-8). */
export interface WireMultipartPart extends WireMultipartHead {
  readonly content: string | Buffer
}

export type WireMultipartEncoding =
  /** `body` is a string when every part is text, else the raw bytes. */
  | { readonly kind: 'encoded'; readonly body: string | Buffer }
  | {
      readonly kind: 'refused'
      readonly reason: 'boundary_collision' | 'invalid_part_header' | 'request_body_too_large'
      readonly detail: string
    }

// @syntactic-regex: rfc RFC 9110 §5.5 — a field value holds no CR, LF or NUL.
const HEADER_BREAK = /[\r\n\0]/

/** WHATWG form-data name / filename escaping: the quote and line breaks that would end the parameter. */
const dispositionValue = (v: string): string =>
  v.replaceAll('\r', '%0D').replaceAll('\n', '%0A').replaceAll('"', '%22')

/** One part's delimiter line and header block, up to and including the blank line before its content. */
export function wireMultipartHead(boundary: string, part: WireMultipartHead): string {
  const filename =
    part.filename === undefined ? '' : `; filename="${dispositionValue(part.filename)}"`
  const type = part.contentType === null ? '' : `Content-Type: ${part.contentType}\r\n`
  return (
    `--${boundary}\r\nContent-Disposition: form-data; name="${dispositionValue(part.name)}"${filename}\r\n` +
    `${type}\r\n`
  )
}

/** The close delimiter after the last part's CRLF. */
export const wireMultipartClose = (boundary: string): string => `--${boundary}--\r\n`

/** Frame `parts` under `boundary` (see the module header). */
export function encodeWireMultipart(
  parts: readonly WireMultipartPart[],
  boundary: string,
): WireMultipartEncoding {
  const marker = `--${boundary}`
  const chunks: Array<string | Buffer> = []
  for (const [index, part] of parts.entries()) {
    const contentType = part.contentType ?? ''
    if (HEADER_BREAK.test(contentType))
      return {
        ...{ kind: 'refused', reason: 'invalid_part_header' },
        detail: `the content type of multipart part ${index} holds a line break or NUL`,
      }
    const values = [part.name, part.filename ?? '', contentType]
    if (part.content.includes(marker) || values.some(v => v.includes(marker)))
      return {
        ...{ kind: 'refused', reason: 'boundary_collision' },
        detail: `the multipart boundary occurs in part ${index}`,
      }
    chunks.push(wireMultipartHead(boundary, part), part.content, '\r\n')
  }
  chunks.push(wireMultipartClose(boundary))
  const bytes = chunks.reduce((n, c) => n + Buffer.byteLength(c), 0)
  if (bytes > REQUEST_BODY_MAX_BYTES)
    return {
      ...{ kind: 'refused', reason: 'request_body_too_large' },
      detail: `the multipart body is ${bytes} bytes; the request body bound is ${REQUEST_BODY_MAX_BYTES} bytes`,
    }
  return {
    kind: 'encoded',
    body: chunks.some(c => typeof c !== 'string')
      ? Buffer.concat(chunks.map(c => (typeof c === 'string' ? Buffer.from(c, 'utf8') : c)))
      : chunks.join(''),
  }
}
