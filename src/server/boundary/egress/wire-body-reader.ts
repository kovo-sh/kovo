/**
 * The one bounded response-body reader behind every Layer-1 transport (H1 pinned, proxied H1, pooled H2, fixture):
 * decodes the content codings, captures at most `cap` decoded bytes losslessly, and settles exactly one
 * {@link WireBodyCapture}. Every way a body can end short (cap, stream budget, unknown coding, corrupt coding) is its own
 * arm; a wire failure (abort, reset, premature close) rejects through `fail` and is never a capture.
 * A charset mislabeled as a coding (`utf-8`) names no transform, so its body reads as sent.
 * {@link openPullWireReadableStream} is the same body for `fetch`-shaped callers, who take the bytes as they arrive.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { Duplex } from 'node:stream'
import type { WireBodyCapture, WireExchangeHead } from '../../core/http/wire-contracts.ts'
import {
  bodilessReasonOf,
  cloneNullProtoHeaders,
  ContentDecodeError,
  responseBodyDecoding,
  settledBodyHeaders,
  unsupportedContentEncodingError,
} from './gateway-headers.ts'
import type { ResponseBodyDecoding } from './gateway-headers.ts'
import { readBoundedStreamBody, streamBodyCodecOf } from './gateway-sse.ts'
import { EgressDeniedError } from './gateway-types.ts'
import { stampWireFailure } from './wire-stream.ts'

/** Wire + settle-once hooks for {@link readWireBody}; the caller owns settlement state. */
export interface WireBodyRead {
  /** Raw wire stream (h2 stream or H1 `IncomingMessage`); emits `aborted` / `close` / `error`. */
  wire: NodeJS.ReadableStream
  exchange: WireExchangeHead
  headers: IncomingHttpHeaders
  cap: number
  /** Read past `cap` to deliver the whole body beside the cut capture, up to this many bytes; `null` = stop at `cap`. */
  wholeBodyMaxBytes: number | null
  /** Transport label used in the abort / premature-close errors. */
  label: string
  isDone: () => boolean
  /** True once the wire delivered its whole body (otherwise `close` is a premature-close failure). */
  wireComplete: () => boolean
  /** Stop reading the wire once the cap is hit. */
  cancelWire: () => void
  /** The wire's trailer fields once it ended (H1 `res.trailers`; H2 the stream's `'trailers'` event, else `{}`). */
  trailers: () => IncomingHttpHeaders
  trackDecomp?: (stream: Duplex | undefined) => void
  /** Told of a finite body as it arrives, each time with all of it so far; `null` = nobody listens before its end. */
  hears: ((soFar: string) => void) | null
  /** Settle with the capture and the headers that describe it; must mark the read done. */
  settle: (capture: WireBodyCapture, headers: IncomingHttpHeaders) => void
  /** The wire failed before the body ended. */
  fail: (err: unknown) => void
}

/** Read one response body to its {@link WireBodyCapture}. */
export function readWireBody(read: WireBodyRead): void {
  const { exchange, headers } = read
  // Before any media-type or coding branch: a 304 names its representation's headers but never carries that body.
  const bodiless = bodilessReasonOf(exchange.method, exchange.status)
  if (bodiless !== null) {
    discardWire(read)
    read.settle({ kind: 'bodiless', reason: bodiless }, cloneNullProtoHeaders(headers))
    return
  }
  const decoding = responseBodyDecoding(headers['content-encoding'])
  const settling: WireBodyRead = {
    ...read,
    fail: err => {
      if (!(err instanceof ContentDecodeError)) return read.fail(err)
      const contentEncoding = String(headers['content-encoding'])
      const { code, message } = err
      read.settle(
        { kind: 'decode_error', contentEncoding, code, message },
        cloneNullProtoHeaders(headers),
      )
    },
  }
  const streamCodec = streamBodyCodecOf(headers)
  if (streamCodec !== null && decoding.kind !== 'unsupported') {
    readBoundedStreamBody(settling, streamCodec, decoding)
  } else readFiniteBody(settling, decoding)
}

/** Let a bodiless response end by itself; one that sends body bytes anyway is cancelled at the first of them. */
function discardWire(read: WireBodyRead): void {
  // The response is already settled by its head, so a later wire error has nothing left to fail.
  read.wire.on('error', () => {})
  read.wire.once('data', () => cancelSettledWire(read))
  read.wire.resume()
}

function cancelSettledWire(read: WireBodyRead): void {
  try {
    read.cancelWire()
  } catch (err) {
    // The capture is already complete; a wire that refuses cancellation only loses the tail it never needed.
    void err
  }
}

/**
 * Settle a finite body at its end: `whole` only when the wire delivered all of it, else `cut`. Node ends the readable of
 * a dropped HTTP/2 stream too, so `end` alone proves nothing. A decoder ends early when bytes follow the coded body; the
 * rest of the wire is then read and dropped, because only its own end tells whether the body was cut.
 */
function onBodyEnd(
  read: Pick<WireBodyRead, 'wire' | 'wireComplete'>,
  source: NodeJS.ReadableStream,
  whole: () => void,
  cut: () => void,
): void {
  const { wire, wireComplete } = read
  let wireEnded = false
  wire.once('end', () => {
    wireEnded = true
  })
  const settle = () => (wireComplete() ? whole() : cut())
  source.once('end', () => {
    if (wireEnded || wireComplete()) return settle()
    wire.once('end', settle)
    wire.unpipe()
    wire.resume()
  })
}

function readFiniteBody(read: WireBodyRead, decoding: ResponseBodyDecoding): void {
  const { wire, headers, cap, label, isDone } = read
  const decoder = decoding.kind === 'decoded' ? decoding.decoder : undefined
  read.trackDecomp?.(decoder)
  const source: NodeJS.ReadableStream = decoder ?? wire
  // Limit 0 stops an unsupported body at its first byte.
  const readLimit = decoding.kind === 'unsupported' ? 0 : Math.max(cap, read.wholeBodyMaxBytes ?? 0)
  const chunks: Buffer[] = []
  let total = 0
  /** The wire was cancelled at `readLimit`: what was read is a prefix of the body. */
  let cancelled = false
  const fail = (err: unknown) => {
    if (isDone()) return
    decoder?.destroy()
    read.fail(err)
  }
  const captured = (): WireBodyCapture => {
    if (decoding.kind === 'unsupported') {
      return {
        kind: 'unsupported_encoding',
        contentEncoding: decoding.contentEncoding,
        hadWireBytes: cancelled,
        trailers: cancelled ? {} : cloneNullProtoHeaders(read.trailers()),
      }
    }
    if (cancelled || total > cap) {
      const prefixBytes = Buffer.concat(chunks, cap)
      return {
        kind: 'truncated',
        prefixBytes,
        prefixUtf8: prefixBytes.toString('utf8'),
        capBytes: cap,
        browserFulfillWholeBytes: cancelled ? null : Buffer.concat(chunks, total),
      }
    }
    const rawBytes = Buffer.concat(chunks, total)
    return {
      kind: 'complete',
      rawBytes,
      utf8Text: rawBytes.toString('utf8'),
      trailers: cloneNullProtoHeaders(read.trailers()),
    }
  }
  const finish = () => {
    if (isDone()) return
    try {
      read.settle(captured(), settledBodyHeaders(headers, decoding))
    } catch (err) {
      fail(err)
    }
  }
  const failCut = () => fail(new Error(`${label} closed prematurely mid-body.`))
  const finishOrFail = (err: unknown) => (cancelled ? finish() : fail(err))
  if (decoding.kind === 'decoded') {
    decoding.pipeFrom(wire, err => {
      if (!isDone()) finishOrFail(err)
    })
  }
  source.on('data', (chunk: Buffer) => {
    if (isDone()) return
    if (total + chunk.length <= readLimit) {
      chunks.push(chunk)
      total += chunk.length
      read.hears?.(Buffer.concat(chunks, total).toString('utf8'))
      return
    }
    if (total < readLimit) chunks.push(chunk.subarray(0, readLimit - total))
    total = readLimit
    cancelled = true
    decoder?.destroy()
    cancelSettledWire(read)
    finish()
  })
  onBodyEnd(read, source, finish, failCut)
  source.once('error', finishOrFail)
  if (source !== wire) wire.once('error', finishOrFail)
  wire.once('aborted', () => finishOrFail(new Error(`${label} aborted mid-body.`)))
  wire.once('close', () => {
    if (!cancelled && !read.wireComplete()) failCut()
    else if (cancelled) finish()
  })
}

/** One response body to hand to a `fetch`-shaped caller as a stream; the opener owns its request. */
export interface PullWireRead {
  readonly wire: NodeJS.ReadableStream
  readonly decoding: ResponseBodyDecoding
  readonly maxBytes: number
  /** Aborting it fails the stream with its reason. */
  readonly signal: AbortSignal
  /** Transport label used in the limit / abort / premature-close errors. */
  readonly label: string
  readonly wireComplete: () => boolean
  readonly cancelWire: () => void
  /** Runs exactly once, when the body ended, failed or was cancelled. */
  readonly release: () => void
}

/**
 * The decoded body as a pull-driven `ReadableStream`: the wire is read only while the consumer keeps up. A body past
 * `maxBytes`, in an unknown coding, corrupt or cut short errors the stream; it never ends early as if it were whole.
 */
export function openPullWireReadableStream(read: PullWireRead): ReadableStream<Uint8Array> {
  const { wire, decoding, maxBytes, signal, label } = read
  const decoder = decoding.kind === 'decoded' ? decoding.decoder : undefined
  const source: NodeJS.ReadableStream = decoder ?? wire
  let done = false
  let total = 0
  let onAbort = () => {}
  const settle = (): boolean => {
    if (done) return false
    done = true
    signal.removeEventListener('abort', onAbort)
    read.release()
    return true
  }
  const stopWire = () => {
    decoder?.destroy()
    read.cancelWire()
  }
  return new ReadableStream<Uint8Array>({
    start(controller) {
      const fail = (err: unknown) => {
        if (!settle()) return
        controller.error(err)
        stopWire()
      }
      onAbort = () =>
        fail(signal.reason instanceof Error ? signal.reason : new Error(`${label} aborted.`))
      source.on('error', fail)
      if (source !== wire) wire.on('error', fail)
      if (signal.aborted) return onAbort()
      signal.addEventListener('abort', onAbort, { once: true })
      if (decoding.kind === 'decoded') decoding.pipeFrom(wire, fail)
      source.on('data', (chunk: Buffer) => {
        if (done) return
        if (decoding.kind === 'unsupported') {
          const unsupported = unsupportedContentEncodingError(decoding.contentEncoding)
          return fail(stampWireFailure(unsupported, 'unreadable_body'))
        }
        total += chunk.byteLength
        if (total > maxBytes) {
          return fail(
            new EgressDeniedError(
              'response_too_large',
              `${label} exceeded the ${maxBytes}-byte size limit.`,
            ),
          )
        }
        controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
        if ((controller.desiredSize ?? 0) <= 0) source.pause()
      })
      const failCut = (how = 'closed prematurely') =>
        fail(stampWireFailure(new Error(`${label} ${how} mid-body.`), 'body_cut'))
      const close = () => {
        if (settle()) controller.close()
      }
      onBodyEnd(read, source, close, failCut)
      wire.once('aborted', () => failCut('aborted'))
      wire.once('close', () => {
        if (!read.wireComplete()) failCut()
      })
    },
    pull() {
      source.resume()
    },
    cancel() {
      if (settle()) stopWire()
    },
  })
}
