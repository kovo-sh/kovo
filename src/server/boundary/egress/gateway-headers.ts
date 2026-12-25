/**
 * `EgressGateway` shared wire helpers: default budgets, null-prototype header parsing, request body
 * normalization, response decompression, and kill-switch signal binding. Reserved prototype keys come from
 * `core/js/proto-keys.ts`.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { Duplex, pipeline } from 'node:stream'
import {
  createBrotliDecompress,
  createGunzip,
  createInflate,
  createInflateRaw,
  createZstdDecompress,
} from 'node:zlib'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'

// ---------------------------------------------------------------------------
// Defaults
// ---------------------------------------------------------------------------

export const DEFAULT_TIMEOUT_MS = 15_000
/**
 * Default per-response capture ceiling: the registered broker body ceiling (4 MiB), never a second, smaller cap. A body
 * up to it captures whole (`bodyTruncated: false`); a body past it settles `bodyTruncated: true` and is sealed as a cut
 * capture (`x-kovo-truncated`), so the kernel fails closed instead of reading a falsely truncated 2–4 MiB response.
 */
export const DEFAULT_MAX_RESPONSE_BYTES = BROKER_RESPONSE_BODY_HARD_MAX_BYTES

// ---------------------------------------------------------------------------
// Header / Body Helpers
// ---------------------------------------------------------------------------

export function headersToRecord(initHeaders?: HeadersInit): Record<string, string> {
  const record: Record<string, string> = {}
  new Headers(initHeaders).forEach((value, key) => {
    record[key] = value
  })
  return record
}

/** The canonical `core/js/proto-keys.ts` table under its egress header-parsing name (never a second copy). */
export const RESERVED_PROTO_HEADER_KEYS: ReadonlySet<string> = RESERVED_PROTO_KEYS

const SINGLE_VALUE_HTTP_HEADERS: Readonly<Record<string, true>> = {
  age: true,
  authorization: true,
  'content-length': true,
  'content-type': true,
  etag: true,
  expires: true,
  from: true,
  host: true,
  'if-modified-since': true,
  'if-unmodified-since': true,
  'last-modified': true,
  location: true,
  'max-forwards': true,
  'proxy-authorization': true,
  referer: true,
  'retry-after': true,
  server: true,
  'user-agent': true,
}

export function isReservedProtoHeaderKey(name: string): boolean {
  return RESERVED_PROTO_HEADER_KEYS.has(name.toLowerCase())
}

/**
 * R3-C-1: Parse Node's flat `IncomingMessage.rawHeaders` array directly into a null-prototype
 * `IncomingHttpHeaders` map, skipping reserved prototype accessor keys (`__proto__`, `constructor`,
 * `prototype`). Never touches Node's lazy `IncomingMessage.headers` getter, which assigns onto a
 * plain object and throws `ERR_PROTO_ACCESS` when an upstream sends a reserved header name.
 */
export function parseRawHeadersNullProto(
  rawHeaders: readonly string[] | undefined,
): IncomingHttpHeaders {
  const out = Object.create(null) as IncomingHttpHeaders
  if (!Array.isArray(rawHeaders)) return out
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const lower = String(rawHeaders[i]).toLowerCase()
    if (!lower || RESERVED_PROTO_HEADER_KEYS.has(lower)) continue
    const value = String(rawHeaders[i + 1])
    if (lower === 'set-cookie') {
      const existing = out['set-cookie']
      if (Array.isArray(existing)) existing.push(value)
      else out['set-cookie'] = [value]
    } else if (lower === 'cookie') {
      out.cookie = out.cookie !== undefined ? `${out.cookie}; ${value}` : value
    } else if (Object.hasOwn(SINGLE_VALUE_HTTP_HEADERS, lower)) {
      if (out[lower] === undefined) out[lower] = value
    } else {
      const existing = out[lower]
      out[lower] = existing === undefined ? value : `${existing}, ${value}`
    }
  }
  return out
}

export function cloneNullProtoHeaders(headers: IncomingHttpHeaders): IncomingHttpHeaders {
  const out = Object.create(null) as IncomingHttpHeaders
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue
    if (RESERVED_PROTO_HEADER_KEYS.has(key.toLowerCase())) continue
    out[key] = Array.isArray(value) ? [...value] : value
  }
  return out
}

export function responseHeadersFromRawHeaders(rawHeaders: readonly string[] | undefined): Headers {
  const headers = new Headers()
  if (!Array.isArray(rawHeaders)) return headers
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = String(rawHeaders[i])
    const lower = name.toLowerCase()
    if (!lower || RESERVED_PROTO_HEADER_KEYS.has(lower)) continue
    headers.append(name, String(rawHeaders[i + 1]))
  }
  return headers
}

export async function normalizeRequestBody(
  body: BodyInit | null | undefined,
): Promise<Buffer | undefined> {
  if (body === undefined || body === null) return undefined
  if (typeof body === 'string') return Buffer.from(body, 'utf8')
  if (Buffer.isBuffer(body)) return body
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength)
  if (body instanceof ArrayBuffer) return Buffer.from(body)
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8')
  if (typeof (body as Blob).arrayBuffer === 'function') {
    return Buffer.from(await (body as Blob).arrayBuffer())
  }
  return Buffer.from(String(body), 'utf8')
}

export function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308
}

export function bindEgressKillSwitchSignal(
  ks: GlobalKillSwitch,
  signal: AbortSignal | null | undefined,
  tenantId: string | null,
): { signal: AbortSignal; release: () => void } {
  return ks.bindSignal(signal ?? new AbortController().signal, tenantId)
}

/**
 * The one bodiless-response rule for every WHATWG `Response` this gateway builds: `HEAD`, any 1xx, 204, 205 and 304
 * (RFC 9110 §9.3.2, §15.2, §15.3.5-6, §15.4.5). `new Response(body)` throws on these statuses unless `body` is null.
 */
export function isBodilessResponse(method: string, status: number): boolean {
  return (
    method.toUpperCase() === 'HEAD' ||
    (status >= 100 && status < 200) ||
    status === 204 ||
    status === 205 ||
    status === 304
  )
}

/** Opens the decoder of one content coding, given the first encoded bytes. */
type ContentCodingOpener = (first: Buffer) => Duplex

/**
 * RFC 9110 §8.4.1.2 `deflate` is a zlib stream, but some servers send bare RFC 1951 blocks. A zlib header's low nibble
 * is always 8 (CM); in a raw stream that nibble would be a stored block with non-zero padding, which encoders never emit.
 */
const openDeflate: ContentCodingOpener = first =>
  (first[0]! & 0x0f) === 0x08 ? createInflate() : createInflateRaw()

function contentCodingOpener(coding: string): ContentCodingOpener | null {
  switch (coding) {
    case 'gzip':
    case 'x-gzip':
      return () => createGunzip()
    case 'deflate':
      return openDeflate
    case 'br':
      return () => createBrotliDecompress()
    case 'zstd':
      return () => createZstdDecompress()
    default:
      return null
  }
}

/**
 * One content-coding layer, opened on its first encoded byte: `deflate` can sniff its framing, and a coded response with
 * no body at all (a 204 or an empty 200) decodes to empty instead of an unexpected-end error. Backpressure passes through.
 */
class ContentCodingDecoder extends Duplex {
  readonly #open: ContentCodingOpener
  #inner: Duplex | null = null

  constructor(open: ContentCodingOpener) {
    super()
    this.#open = open
  }

  #start(first: Buffer): Duplex {
    const inner = this.#open(first)
    inner.on('data', (chunk: Buffer) => {
      if (!this.push(chunk)) inner.pause()
    })
    inner.once('end', () => this.push(null))
    // A cut stream errors after `finish`, so completion is only ever taken from `end`.
    inner.on('error', err => this.destroy(err))
    return inner
  }

  override _write(chunk: Buffer, _encoding: BufferEncoding, done: (err?: Error | null) => void) {
    if (chunk.length === 0) return done()
    this.#inner ??= this.#start(chunk)
    this.#inner.write(chunk, done)
  }

  override _final(done: (err?: Error | null) => void) {
    if (this.#inner) this.#inner.end()
    else this.push(null)
    done()
  }

  override _read() {
    this.#inner?.resume()
  }

  override _destroy(err: Error | null, done: (err?: Error | null) => void) {
    this.#inner?.destroy()
    done(err)
  }
}

/**
 * Some apps put their charset in `Content-Encoding` (`utf-8`). A WHATWG character-encoding label names no transform of the
 * body, so it is no coding layer; the platform's label registry decides, and every other unknown token stays unsupported.
 */
function isCharsetLabel(token: string): boolean {
  try {
    new TextDecoder(token)
    return true
  } catch (err) {
    if (err instanceof RangeError) return false
    throw err
  }
}

/** How a response body leaves its `Content-Encoding`; an `unsupported` body is unreadable, never raw bytes to pass on. */
export type ResponseBodyDecoding =
  | { readonly kind: 'identity' }
  | {
      readonly kind: 'decoded'
      /** Emits the fully decoded body; destroying it tears down every layer. */
      readonly decoder: Duplex
      /** Pipe the encoded wire through every layer; `onError` receives a wire or decode failure. */
      readonly pipeFrom: (wire: NodeJS.ReadableStream, onError: (err: Error) => void) => void
    }
  | { readonly kind: 'unsupported'; readonly contentEncoding: string }

/** Codings are listed in the order they were applied (RFC 9110 §8.4), so the layers are undone right to left. */
export function responseBodyDecoding(
  rawEncoding: string | string[] | undefined,
): ResponseBodyDecoding {
  const contentEncoding = Array.isArray(rawEncoding) ? rawEncoding.join(', ') : (rawEncoding ?? '')
  const layers: Duplex[] = []
  for (const token of contentEncoding.split(',').reverse()) {
    const coding = token.trim().toLowerCase()
    if (coding === '' || coding === 'identity') continue
    const open = contentCodingOpener(coding)
    if (open === null) {
      if (isCharsetLabel(coding)) continue
      return { kind: 'unsupported', contentEncoding }
    }
    layers.push(new ContentCodingDecoder(open))
  }
  const decoder = layers.at(-1)
  if (decoder === undefined) return { kind: 'identity' }
  return {
    kind: 'decoded',
    decoder,
    pipeFrom: (wire, onError) => {
      pipeline([wire, ...layers], err => {
        if (err) onError(err)
      })
    },
  }
}

/** Failure of a `fetch`-shaped read whose body bytes carry a coding this gateway cannot undo. */
export function unsupportedContentEncodingError(contentEncoding: string): Error {
  return new Error(
    `Egress response body has an unsupported Content-Encoding: ${JSON.stringify(contentEncoding)}.`,
  )
}

/**
 * Shared transport catch path: returns the error to throw. A kill-switch trip (the bound signal's
 * reason, or a switch that is now active, which throws here) wins over the transport error it
 * caused; any other error is returned as-is.
 */
export function killSwitchAwareEgressError(
  ks: GlobalKillSwitch,
  tenantId: string | null,
  signal: AbortSignal,
  err: unknown,
): unknown {
  if (signal.aborted && signal.reason instanceof KillSwitchTrippedError) {
    return signal.reason
  }
  if (ks.isActive(tenantId)) ks.assertAllowed(tenantId)
  return err
}
