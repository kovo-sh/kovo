/**
 * The one bounded response-body reader behind every Layer-1 transport (H1 pinned, proxied H1, pooled H2, fixture):
 * decodes the content codings, captures at most `cap` decoded bytes losslessly, and settles exactly one
 * {@link WireBodyCapture}. Every way a body can end short (cap, stream budget, unknown coding, corrupt coding) is its own
 * arm; a wire failure (abort, reset, premature close) rejects through `fail` and is never a capture.
 * A charset mislabeled as a coding (`utf-8`) names no transform, so its body reads as sent.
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
} from './gateway-headers.ts'
import type { ResponseBodyDecoding } from './gateway-headers.ts'
import { readBoundedStreamBody, streamBodyCodecOf } from './gateway-sse.ts'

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
      return
    }
    if (total < readLimit) chunks.push(chunk.subarray(0, readLimit - total))
    total = readLimit
    cancelled = true
    decoder?.destroy()
    cancelSettledWire(read)
    finish()
  })
  source.once('end', finish)
  source.once('error', finishOrFail)
  if (source !== wire) wire.once('error', finishOrFail)
  wire.once('aborted', () => finishOrFail(new Error(`${label} aborted mid-body.`)))
  wire.once('close', () => {
    if (!cancelled && !read.wireComplete()) fail(new Error(`${label} closed prematurely mid-body.`))
    else if (cancelled) finish()
  })
}
