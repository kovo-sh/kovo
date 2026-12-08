/**
 * Binary request-body carriers for `CodingProveHost` (`layer: verify`).
 *
 * `binaryCarrierBodyOf` is the ONE body projection for a script's binary carriers (`multipart`, `bodyBase64`, a
 * `Uint8Array` `body`), called only by the strict `normalizeProveHttpCall` normalizer. A byte-capable transport
 * (`CodingProveHostOptions.send.byteBodies`) receives them as structured `multipartParts` (`buildMultipartParts`) or
 * canonical `bodyBase64` (`canonicalBodyBase64`), so PNG / PDF / ZIP bytes reach the wire byte-identical; a text-only
 * transport gets the byte-exact UTF-8 projection (`wireTextOfBytes`), failing closed
 * (`binary_body_requires_byte_transport`) on non-UTF-8 bytes.
 *
 * Recorded exchanges carry a secret-free text transcript of the wire body (text part values verbatim for mint-handle
 * custody, binary payloads only as a content digest); the original wire body is kept host-side per recorded exchange
 * so host settlement replays resend the exact bytes.
 */
import { createHash } from 'node:crypto'
import { isUint8Array } from 'node:util/types'

import {
  buildMultipartBody,
  buildMultipartParts,
  canonicalBodyBase64,
  decodeBodyBase64,
  wireTextOfBytes,
  type ProveMultipartWirePart,
} from './prove-http-body.ts'

/** Structured byte-transport body: exactly one of `multipartParts` / `bodyBase64` (never beside a text `body`). */
export interface ProveWireBody {
  readonly multipartParts?: readonly ProveMultipartWirePart[]
  readonly bodyBase64?: string
}

/**
 * The projected body of a request's binary carrier (`multipart` / `bodyBase64` / `Uint8Array` `body`; the caller has
 * already refused conflicting carriers), or `undefined` when it carries none. `contentType: null` drops any script
 * content type (the byte transport owns the multipart boundary); `force` replaces a script content type.
 * Refusals throw `ProveHttpBodyError` with their structured reason.
 */
export function binaryCarrierBodyOf(
  raw: Readonly<Record<string, unknown>>,
  byteBodies: boolean,
):
  | {
      readonly text?: string
      readonly wire?: ProveWireBody
      readonly contentType: string | null
      readonly force: boolean
    }
  | undefined {
  const octet = { contentType: 'application/octet-stream', force: false } as const
  if (raw['multipart'] !== undefined && raw['multipart'] !== null) {
    if (byteBodies) {
      const multipartParts = buildMultipartParts(raw['multipart'])
      return { wire: { multipartParts }, contentType: null, force: true }
    }
    const built = buildMultipartBody(raw['multipart'])
    return { text: wireTextOfBytes(built.bytes), contentType: built.contentType, force: true }
  }
  if (raw['bodyBase64'] !== undefined && raw['bodyBase64'] !== null) {
    if (byteBodies)
      return { wire: { bodyBase64: canonicalBodyBase64(raw['bodyBase64']) }, ...octet }
    return { text: wireTextOfBytes(decodeBodyBase64(raw['bodyBase64'])), ...octet }
  }
  const view = raw['body']
  if (!isUint8Array(view)) return undefined
  const bytes = Buffer.from(view.buffer, view.byteOffset, view.byteLength)
  // An empty in-memory byte `body` stays an empty text body on every transport.
  if (byteBodies && bytes.byteLength > 0) {
    return { wire: { bodyBase64: bytes.toString('base64') }, ...octet }
  }
  return { text: wireTextOfBytes(bytes), ...octet }
}

/** The structured wire body a request carries, if any. */
export function proveWireBodyOf(req: ProveWireBody): ProveWireBody | undefined {
  if (req.multipartParts !== undefined) return { multipartParts: req.multipartParts }
  return req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : undefined
}

/** Map every script-authored text of a wire body (part values / filenames); binary payloads are opaque bytes. */
export function mapProveWireBodyText(
  body: ProveWireBody,
  fn: (t: string) => string,
): ProveWireBody {
  if (!body.multipartParts) return body
  return {
    multipartParts: body.multipartParts.map(p => ({
      ...p,
      ...(p.value !== undefined ? { value: fn(p.value) } : {}),
      ...(p.filename !== undefined ? { filename: fn(p.filename) } : {}),
    })),
  }
}

const digestOf = (base64: string): string => {
  const bytes = Buffer.from(base64, 'base64')
  return `[binary sha256:${createHash('sha256').update(bytes).digest('hex')} bytes:${bytes.length}]`
}

/**
 * Secret-free, non-JSON text transcript of a wire body for the recorded exchange: text part values verbatim (mint
 * handles stay visible to custody), binary payloads as a content digest only.
 */
export function proveWireBodyTranscript(body: ProveWireBody): string {
  if (!body.multipartParts) return digestOf(body.bodyBase64 ?? '')
  return body.multipartParts
    .map(p => {
      const head = [`--part name=${JSON.stringify(p.name)}`]
      if (p.filename !== undefined) head.push(`filename=${JSON.stringify(p.filename)}`)
      if (p.contentType !== undefined) head.push(`type=${JSON.stringify(p.contentType)}`)
      return `${head.join('; ')}\r\n${p.value ?? digestOf(p.contentBase64 ?? '')}`
    })
    .join('\r\n')
}

/** Host-side wire body of each recorded exchange (settlement replays resend the exact bytes). */
const WIRE_BODY_OF_EXCHANGE = new WeakMap<object, ProveWireBody>()

export function rememberProveWireBody(exchange: object, body: ProveWireBody | undefined): void {
  if (body) WIRE_BODY_OF_EXCHANGE.set(exchange, body)
}

/** Replay fields of a recorded exchange: its wire body (text-mapped by `fn`), or nothing for text exchanges. */
export function replayProveWireBody(exchange: object, fn?: (t: string) => string): ProveWireBody {
  const body = WIRE_BODY_OF_EXCHANGE.get(exchange)
  if (!body) return {}
  return fn ? mapProveWireBodyText(body, fn) : body
}
