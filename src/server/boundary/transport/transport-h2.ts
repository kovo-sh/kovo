/** HTTP/2 helpers for the RequestBroker Layer-1 transport (split from `transport.ts`). */
import type { IncomingHttpHeaders } from 'node:http'
import type {
  ClientHttp2Session,
  ClientHttp2Stream,
  IncomingHttpHeaders as Http2IncomingHeaders,
  IncomingHttpStatusHeader,
  OutgoingHttpHeaders,
} from 'node:http2'
import type { Socket as NetSocket } from 'node:net'
import type { TLSSocket } from 'node:tls'
import { connectionNominated, h2RequestFieldAllowed } from '../../core/http/hop-by-hop.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { WireExchangeHead } from '../../core/http/wire-contracts.ts'
import { isReservedProtoHeaderKey } from '../egress/gateway.ts'
import { originFormOf, readCappedResponseBody } from '../egress/gateway-http1.ts'
import type { CappedResponseBody } from '../egress/gateway-http1.ts'
import { wireAbortReason, wireFailureOf } from '../egress/wire-stream.ts'
import type { WireFailureKind } from '../egress/wire-stream.ts'
import { canonicalizeUniqueHeaders } from './transport-config.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

// The one shared lossless capped reader lives in the egress layer (egress never imports transport).
export { readCappedResponseBody } from '../egress/gateway-http1.ts'
export type { CappedResponseBody } from '../egress/gateway-http1.ts'

// ---------------------------------------------------------------------------
// HTTP/2 transport
// ---------------------------------------------------------------------------

/** The peer cannot speak h2. Only raised before any request was submitted, so HTTP/1.1 may always carry it instead. */
export class H2UnavailableError extends Error {
  static {
    brandAcrossModuleCopies(this, 'H2UnavailableError')
  }

  readonly wireFailure: WireFailureKind = 'h2_unavailable'
  constructor(message: string) {
    super(message)
    this.name = 'H2UnavailableError'
  }
}

export type Http2PoolEntry = {
  session: ClientHttp2Session
  key: string
  authority: string
  lastUsed: number
  socket: NetSocket | TLSSocket
}

/** Closed Node `error.code` set for an origin that cannot speak h2 (never a `startsWith('ERR_HTTP2_')` prefix match). */
// @syntactic-regex: wire-grammar RFC 9113 / TLS ALPN failure codes as Node `error.code` values — exact match
export const h2UnavailableCodes: ReadonlySet<string> = new Set([
  'ERR_HTTP2_ERROR',
  'ERR_HTTP2_PROTOCOL_ERROR',
  'ERR_HTTP2_SESSION_ERROR',
  'ERR_HTTP2_STREAM_ERROR',
  'ERR_HTTP2_INVALID_SESSION',
  'ERR_SSL_WRONG_VERSION_NUMBER',
  'ERR_SSL_NO_APPLICATION_PROTOCOL',
])

export function h2Headers(
  url: URL,
  method: string,
  headers: HeaderBag,
  rawPath?: string,
): OutgoingHttpHeaders {
  const normalized = canonicalizeUniqueHeaders({ ...(headers ?? {}) }, 'HTTP/2 headers')
  // Connection-specific fields (and every name `Connection` nominates) are illegal on HTTP/2 (RFC 9113 §8.2.2).
  const nominated = connectionNominated(normalized)
  const fields = Object.entries(normalized).filter(
    ([k, v]) => !k.startsWith(':') && h2RequestFieldAllowed(k, String(v)) && !nominated.has(k),
  )
  return {
    ':method': method,
    ':scheme': url.protocol.replace(':', ''),
    ':authority': url.host,
    ':path': originFormOf(url, rawPath),
    ...Object.fromEntries(fields),
  }
}

/**
 * Watch a just-opened request `stream` for the peer's END_STREAM flag, the only proof that an h2 body is whole (RFC 9113
 * §8.1). Node has no event for it and also ends the readable of a stream that a reset, a GOAWAY or a lost connection cut,
 * even with `rstCode` 0. But it marks a cut stream closed before it ends the readable, and END_STREAM ends an open one.
 */
export function watchH2EndStream(stream: ClientHttp2Stream): () => boolean {
  let endStream = false
  const push = stream.push.bind(stream)
  stream.push = (chunk, encoding) => {
    if (chunk === null && !stream.closed) endStream = true
    return push(chunk, encoding)
  }
  return () => endStream
}

/**
 * Extract the response body from an h2 stream via the shared {@link readCappedResponseBody} (a `text/event-stream`
 * stream settles through its bounded SSE capture and is cancelled with `NGHTTP2_CANCEL` on a budget cut).
 */
export function collectH2Body(
  stream: ClientHttp2Stream,
  endStreamSeen: () => boolean,
  exchange: WireExchangeHead,
  headers: IncomingHttpHeaders,
  cap: number,
  wholeBodyMaxBytes: number | null,
): Promise<CappedResponseBody> {
  return new Promise((resolve, reject) => {
    let settled = false
    // HTTP/2 trailer fields arrive as a trailing HEADERS frame before the stream ends (RFC 9113 §8.1).
    let trailers: IncomingHttpHeaders = {}
    stream.once('trailers', fields => {
      trailers = fields
    })
    readCappedResponseBody({
      wire: stream,
      exchange,
      trailers: () => trailers,
      headers,
      cap,
      wholeBodyMaxBytes,
      label: 'HTTP/2 stream',
      isDone: () => settled,
      wireComplete: () => stream.readableEnded && endStreamSeen(),
      cancelWire: () => stream.close(8 /* NGHTTP2_CANCEL */),
      settle: body => {
        settled = true
        resolve(body)
      },
      fail: err => {
        settled = true
        reject(err)
      },
    })
  })
}

/** Close and drop least-recently-used pooled sessions until the pool fits `maxSessions`. */
export function evictOldestSessions(
  sessions: Map<string, Http2PoolEntry>,
  maxSessions: number,
): void {
  while (sessions.size > maxSessions) {
    let oldestKey: string | undefined
    let oldest = Infinity
    for (const [key, entry] of sessions) {
      if (entry.lastUsed < oldest) {
        oldest = entry.lastUsed
        oldestKey = key
      }
    }
    if (!oldestKey) break
    const entry = sessions.get(oldestKey)
    sessions.delete(oldestKey)
    try {
      entry?.session.close()
    } catch {
      /* ignore */
    }
  }
}

/**
 * Resolve once the peer proved it speaks h2: its SETTINGS frame, the first thing an h2 server sends (RFC 9113 §3.4).
 * Node's `connect` event only means the socket is open, and a request submitted then may reach a peer that is not h2.
 */
export function awaitH2Connect(session: ClientHttp2Session, signal: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const settle = (finish: () => void) => {
      signal.removeEventListener('abort', onAbort)
      session.off('remoteSettings', onSettings)
      session.off('error', onError)
      session.off('close', onClose)
      finish()
    }
    const onAbort = () => settle(() => reject(wireAbortReason(signal, 'connect')))
    const onSettings = () => settle(resolve)
    const onError = (err: Error) => settle(() => reject(err))
    const onClose = () =>
      settle(() => reject(new H2UnavailableError('peer closed before its HTTP/2 SETTINGS')))
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    session.on('remoteSettings', onSettings)
    session.on('error', onError)
    session.on('close', onClose)
  })
}

/** Null-prototype response headers from an HTTP/2 response (pseudo + reserved keys dropped). */
export function normalizeH2ResponseHeaders(
  rawHeaders: Http2IncomingHeaders & IncomingHttpStatusHeader,
): IncomingHttpHeaders {
  const responseHeaders = Object.create(null) as IncomingHttpHeaders
  for (const [k, v] of Object.entries(rawHeaders)) {
    if (k.startsWith(':')) continue
    const lower = k.toLowerCase()
    if (isReservedProtoHeaderKey(lower)) continue
    if (lower === 'set-cookie') {
      responseHeaders[lower] = Array.isArray(v) ? v.map(String) : [String(v)]
    } else {
      responseHeaders[lower] = Array.isArray(v) ? v.map(String).join(', ') : String(v)
    }
  }
  return responseHeaders
}

/**
 * True when an h2 attempt failed for a protocol-level reason (the origin should stay on HTTP/1.1): a typed
 * `h2_unavailable` stamp / {@link H2UnavailableError}, or a closed {@link h2UnavailableCodes} code — never message prose.
 */
export function isH2ProtocolFailure(err: unknown): boolean {
  if (err instanceof H2UnavailableError || wireFailureOf(err) === 'h2_unavailable') return true
  const code =
    typeof err === 'object' && err !== null ? (err as { code?: unknown }).code : undefined
  return typeof code === 'string' && h2UnavailableCodes.has(code)
}

/** Grace a pooled session gets to drain in-flight streams on close() before it is destroyed. */
const H2_CLOSE_GRACE_MS = 1_000

/**
 * Close every pooled session and empty the pool. A session still connecting is destroyed at
 * once; a connected one gets `close()` plus an unref'd grace timer that escalates to `destroy()`
 * so a peer that never acks GOAWAY cannot pin the socket open.
 */
export function closeAllSessions(sessions: Map<string, Http2PoolEntry>): void {
  for (const entry of sessions.values()) {
    const { session, socket } = entry
    if (session.destroyed) continue
    if (session.connecting) {
      session.destroy()
      socket.destroy()
      continue
    }
    session.close()
    // Only a live emitter can report `close` to cancel the escalation; a handle without `once`
    // (already torn down, or a test double) has nothing left to drain.
    if (session.destroyed || typeof session.once !== 'function') continue
    const escalate = setTimeout(() => {
      if (!session.destroyed) session.destroy()
      socket.destroy()
    }, H2_CLOSE_GRACE_MS)
    escalate.unref()
    session.once('close', () => clearTimeout(escalate))
  }
  sessions.clear()
}
