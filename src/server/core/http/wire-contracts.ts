/**
 * Pure wire-body contracts: the one body a request puts on the wire, and how one bounded read of a response body ended,
 * each as one exhaustive union instead of a truncation boolean or a body / flag pair. Types only (zero I/O), so every layer above `core` names the same outcome.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { SseEvent } from './sse-parser.ts'
import type { HostTick, StreamHorizon } from './stream-horizon.ts'

/** The one body of a request, sealed when it is staged: exactly what the wire carries (`utf8` text is sent as UTF-8). */
export type WireRequestBody =
  | { readonly kind: 'empty' }
  | { readonly kind: 'utf8'; readonly text: string }
  | {
      /** A raw binary body (`partCount` 0) or a multipart body with at least one binary part. */
      readonly kind: 'bytes'
      readonly wireBytes: Buffer
      readonly contentType: string
      readonly partCount: number
      readonly binaryPartCount: number
    }

/** The request method and response status a body belongs to: together they decide whether a body can exist at all. */
export interface WireExchangeHead {
  readonly method: string
  readonly status: number
}

/** Why a response has no body by definition (RFC 9110 §9.3.2, §15.2, §15.3.5-6, §15.4.5). */
export type BodilessReason = 'head' | '1xx' | '204' | '205' | '304'

/** Serialized capture marker for the raw HTTP response projection. */
export type WireBodyCaptureFlag =
  | { readonly bodyTruncated: false; readonly wholeBytes?: never }
  | {
      readonly bodyTruncated: true
      /** The whole decoded body behind a cut capture, when requested for browser delivery. Never evidence. */
      readonly wholeBytes?: Buffer
    }

/** One blank-line-dispatched event (a complete unit) stamped with the host tick of its dispatch. */
export interface HostTickedSseEvent extends SseEvent {
  readonly tick: HostTick
}

/** Honest outcome of one bounded SSE capture (carried on the settled body as `sseCapture`). */
export interface SseCaptureSummary {
  readonly horizon: StreamHorizon
  /** Dispatched events in stream order (ticks strictly increasing); a trailing fragment is never among them. */
  readonly events: readonly HostTickedSseEvent[]
  /** Captured decoded bytes. */
  readonly bytes: number
}

/** A bounded capture of a streaming body; `horizon` alone says whether it saw the whole stream. */
interface StreamHorizonCapture {
  readonly kind: 'stream_horizon'
  readonly rawBytes: Buffer
  readonly utf8Text: string
  readonly horizon: StreamHorizon
  /** `{}` when the capture was cut before the server ended the stream. */
  readonly trailers: IncomingHttpHeaders
}

/**
 * How one response body read ended. Bytes are always post-decompression. A wire failure (abort, reset, premature close)
 * is never a capture: the read rejects.
 */
export type WireBodyCapture =
  | { readonly kind: 'bodiless'; readonly reason: BodilessReason }
  | {
      readonly kind: 'complete'
      readonly rawBytes: Buffer
      readonly utf8Text: string
      readonly trailers: IncomingHttpHeaders
    }
  | {
      readonly kind: 'truncated'
      /** Exactly the first `capBytes` decoded bytes. */
      readonly prefixBytes: Buffer
      readonly prefixUtf8: string
      readonly capBytes: number
      /** The whole body for a browser page to load, never evidence; `null` when not asked for or past that limit too. */
      readonly browserFulfillWholeBytes: Buffer | null
    }
  | (StreamHorizonCapture & { readonly codec: 'sse'; readonly sseCapture: SseCaptureSummary })
  | (StreamHorizonCapture & { readonly codec: 'ndjson' })
  | {
      /** A coding this host cannot undo: the bytes are unreadable, so none are kept. */
      readonly kind: 'unsupported_encoding'
      readonly contentEncoding: string
      readonly hadWireBytes: boolean
      /** `{}` when the read stopped at the first unreadable byte. */
      readonly trailers: IncomingHttpHeaders
    }
  | {
      /** The wire delivered bytes its declared coding rejects (corrupt or cut short). */
      readonly kind: 'decode_error'
      readonly contentEncoding: string
      readonly code: string
      readonly message: string
    }
