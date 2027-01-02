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
import { BROKER_CUT_MARK_HEADER } from '../../core/http/stream-horizon.ts'
import type { BodilessReason } from '../../core/http/wire-contracts.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'
import { KillSwitchTrippedError } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { LowerCaseHeaders } from './wire-header-value.ts'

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

export { isRedirectStatus } from '../../core/http/redirect-location.ts'

/** Response header a recording transport stamps its host fact-log exchange id on; a target's own copy is never one. */
export const EXCHANGE_ID_HEADER = 'x-kovo-exchange-id'

export function headersToRecord(initHeaders?: HeadersInit): LowerCaseHeaders {
  // WHATWG `Headers` iterates lower-cased names. Repeated Set-Cookie entries keep the last value here.
  return Object.fromEntries(new Headers(initHeaders)) as LowerCaseHeaders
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
 * Names never ingested from the wire: reserved prototype keys, and the broker's own cut mark. Only the host stamps that
 * mark, after ingestion, so an app that sends it cannot pass a whole response off as a cut one.
 */
function isDroppedWireHeader(lower: string): boolean {
  return RESERVED_PROTO_HEADER_KEYS.has(lower) || lower === BROKER_CUT_MARK_HEADER
}

/**
 * R3-C-1: Parse Node's flat `IncomingMessage.rawHeaders` array directly into a null-prototype
 * `IncomingHttpHeaders` map, skipping reserved prototype accessor keys (`__proto__`, `constructor`,
 * `prototype`) and a forged broker cut mark. Never touches Node's lazy `IncomingMessage.headers` getter, which assigns onto a
 * plain object and throws `ERR_PROTO_ACCESS` when an upstream sends a reserved header name.
 */
export function parseRawHeadersNullProto(
  rawHeaders: readonly string[] | undefined,
): IncomingHttpHeaders {
  const out = Object.create(null) as IncomingHttpHeaders
  if (!Array.isArray(rawHeaders)) return out
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const lower = String(rawHeaders[i]).toLowerCase()
    if (!lower || isDroppedWireHeader(lower)) continue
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
    if (isDroppedWireHeader(key.toLowerCase())) continue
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
    if (!lower || isDroppedWireHeader(lower)) continue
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

export function bindEgressKillSwitchSignal(
  ks: GlobalKillSwitch,
  signal: AbortSignal | null | undefined,
  tenantId: string | null,
): { signal: AbortSignal; release: () => void } {
  return ks.bindSignal(signal ?? new AbortController().signal, tenantId)
}

/** Which bodiless rule a response falls under, or `null` when it may carry a body. */
export function bodilessReasonOf(method: string, status: number): BodilessReason | null {
  if (method.toUpperCase() === 'HEAD') return 'head'
  if (status >= 100 && status < 200) return '1xx'
  if (status === 204) return '204'
  if (status === 205) return '205'
  if (status === 304) return '304'
  return null
}

/**
 * The one bodiless-response rule for every WHATWG `Response` this gateway builds: `HEAD`, any 1xx, 204, 205 and 304
 * (RFC 9110 §9.3.2, §15.2, §15.3.5-6, §15.4.5). `new Response(body)` throws on these statuses unless `body` is null.
 */
export function isBodilessResponse(method: string, status: number): boolean {
  return bodilessReasonOf(method, status) !== null
}

/** How to open one content coding's decoder: it is built from the first `headBytes` encoded bytes (fewer only at EOF). */
interface ContentCodingOpener {
  readonly headBytes: number
  readonly open: (head: Buffer) => Duplex
}

/**
 * RFC 9110 §8.4.1.2 `deflate` is a zlib stream, but some servers send bare RFC 1951 blocks. A zlib stream opens with the
 * two-byte RFC 1950 §2.2 header: CM 8, window size (CINFO) at most 7, and CMF·256 + FLG a multiple of 31. No raw stream
 * is shorter than two bytes, so a one-byte body is a cut stream and fails as one.
 *
 * Residual Heuristic (Debt): a raw stream can satisfy the header check by chance and then fails to decode. Delete the raw
 * fallback once no supported target sends non-conformant raw deflate.
 */
function openDeflate(head: Buffer): Duplex {
  if (head.length < 2) return createInflate()
  const cmf = head[0]!
  const isZlib = (cmf & 0x0f) === 8 && cmf >> 4 <= 7 && ((cmf << 8) | head[1]!) % 31 === 0
  return isZlib ? createInflate() : createInflateRaw()
}

function contentCodingOpener(coding: string): ContentCodingOpener | null {
  switch (coding) {
    case 'gzip':
    case 'x-gzip':
      return { headBytes: 1, open: () => createGunzip() }
    case 'deflate':
      return { headBytes: 2, open: openDeflate }
    case 'br':
      return { headBytes: 1, open: () => createBrotliDecompress() }
    case 'zstd':
      return { headBytes: 1, open: () => createZstdDecompress() }
    default:
      return null
  }
}

/** Bytes a declared content coding rejects: a fact about the body, unlike a wire failure. */
export class ContentDecodeError extends Error {
  static {
    brandAcrossModuleCopies(this, 'ContentDecodeError')
  }
  readonly code: string
  constructor(coding: string, cause: Error) {
    super(`Response body is not valid ${coding}: ${cause.message}`, { cause })
    this.name = 'ContentDecodeError'
    this.code = (cause as NodeJS.ErrnoException).code ?? 'ERR_CONTENT_DECODE'
  }
}

/**
 * One content-coding layer, opened once its head bytes arrived: `deflate` can read its two-byte framing however the wire
 * is chunked, and a coded response with no body at all (a 204 or an empty 200) decodes to empty instead of an
 * unexpected-end error. Backpressure passes through.
 */
class ContentCodingDecoder extends Duplex {
  readonly #coding: string
  readonly #opener: ContentCodingOpener
  #head: Buffer = Buffer.alloc(0)
  #inner: Duplex | null = null

  constructor(coding: string, opener: ContentCodingOpener) {
    super()
    this.#coding = coding
    this.#opener = opener
  }

  #start(head: Buffer): Duplex {
    const inner = this.#opener.open(head)
    inner.on('data', (chunk: Buffer) => {
      if (!this.push(chunk)) inner.pause()
    })
    inner.once('end', () => this.push(null))
    // A cut stream errors after `finish`, so completion is only ever taken from `end`.
    inner.on('error', err => this.destroy(new ContentDecodeError(this.#coding, err)))
    this.#inner = inner
    return inner
  }

  override _write(chunk: Buffer, _encoding: BufferEncoding, done: (err?: Error | null) => void) {
    if (chunk.length === 0) return done()
    if (this.#inner) {
      this.#inner.write(chunk, done)
      return
    }
    const head = this.#head.length === 0 ? chunk : Buffer.concat([this.#head, chunk])
    if (head.length < this.#opener.headBytes) {
      this.#head = head
      return done()
    }
    this.#start(head).write(head, done)
  }

  override _final(done: (err?: Error | null) => void) {
    if (this.#inner) this.#inner.end()
    else if (this.#head.length > 0) this.#start(this.#head).end(this.#head)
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
    const opener = contentCodingOpener(coding)
    if (opener === null) {
      if (isCharsetLabel(coding)) continue
      return { kind: 'unsupported', contentEncoding }
    }
    layers.push(new ContentCodingDecoder(coding, opener))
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

/** The response headers beside a settled body: a decoded body no longer has the wire's coding or length. */
export function settledBodyHeaders(
  headers: IncomingHttpHeaders,
  decoding: ResponseBodyDecoding,
): IncomingHttpHeaders {
  const out = cloneNullProtoHeaders(headers)
  if (decoding.kind === 'decoded') {
    delete out['content-encoding']
    delete out['content-length']
  }
  return out
}

/** Failure of a `fetch`-shaped read whose body bytes carry a coding this gateway cannot undo. */
export function unsupportedContentEncodingError(contentEncoding: string): Error {
  return new Error(
    `Egress response body has an unsupported Content-Encoding: ${JSON.stringify(contentEncoding)}.`,
  )
}

/**
 * Why the loopback proxy answered a plain-HTTP request itself, although it had let the request out: its own time limit ran
 * out, the target refused or dropped the connection or sent what no HTTP parser reads, or the exchange failed otherwise.
 */
export type OwnAnswerReason =
  | 'time_limit'
  | 'connection_refused'
  | 'connection_reset'
  | 'unreadable_answer'
  | 'failed'

/**
 * Marks such an answer, with its {@link OwnAnswerReason}. The proxy strips the name from every response it relays, so on a
 * plain-HTTP exchange no target can set it; what comes through a CONNECT tunnel is the target's own words.
 */
export const OWN_ANSWER_HEADER = 'x-kovo-own-answer'

/** The reason a failed connection to the target states by its Node error code (`HPE_*`: Node's HTTP parser). */
export function connectionFailureReason(error: unknown): Exclude<OwnAnswerReason, 'time_limit'> {
  const code = error instanceof Error && 'code' in error ? error.code : undefined
  if (typeof code === 'string' && code.startsWith('HPE_')) return 'unreadable_answer'
  switch (code) {
    case 'ECONNREFUSED':
      return 'connection_refused'
    case 'ECONNRESET':
    case 'EPIPE':
      return 'connection_reset'
    default:
      return 'failed'
  }
}

/** Why the proxy itself made the answer to `url`, or null when the target answered. */
export function ownAnswerReason(
  url: string,
  headers: Readonly<Record<string, string | readonly string[]>>,
): OwnAnswerReason | null {
  if (URL.parse(url)?.protocol !== 'http:') return null
  const said = Object.entries(headers).find(
    ([name]) => name.toLowerCase() === OWN_ANSWER_HEADER,
  )?.[1]
  switch (said) {
    case 'time_limit':
    case 'connection_refused':
    case 'connection_reset':
    case 'unreadable_answer':
    case 'failed':
      return said
    default:
      return null
  }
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
