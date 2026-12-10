/** HTTP/2 helpers for the RequestBroker Layer-1 transport (split from `transport.ts`). */
import type { IncomingHttpHeaders } from 'node:http'
import type {
  ClientHttp2Session,
  ClientHttp2Stream,
  IncomingHttpHeaders as Http2IncomingHeaders,
  IncomingHttpStatusHeader,
} from 'node:http2'
import type { Socket as NetSocket } from 'node:net'
import type { TLSSocket } from 'node:tls'
import { pipeline } from 'node:stream'
import type { Duplex } from 'node:stream'
import { createBrotliDecompress, createGunzip, createInflate } from 'node:zlib'
import { cloneNullProtoHeaders, isReservedProtoHeaderKey } from '../egress/gateway.ts'
import { rawWirePathOf } from '../egress/gateway-http1.ts'
import {
  canonicalizeUniqueHeaders,
  defaultUserAgent,
  fillHeaderProfileGaps,
} from './transport-config.ts'
import type { TransportConfig } from './transport-config.ts'

// ---------------------------------------------------------------------------
// HTTP/2 transport
// ---------------------------------------------------------------------------

export class H2UnavailableError extends Error {
  readonly safeToRetry: boolean
  constructor(message: string, safeToRetry: boolean) {
    super(message)
    this.name = 'H2UnavailableError'
    this.safeToRetry = safeToRetry
  }
}

export type Http2PoolEntry = {
  session: ClientHttp2Session
  key: string
  authority: string
  lastUsed: number
  socket: NetSocket | TLSSocket
}

export const h2UnavailableCodes = new Set([
  'ERR_HTTP2_ERROR',
  'ERR_HTTP2_PROTOCOL_ERROR',
  'ERR_HTTP2_STREAM_ERROR',
  'ERR_HTTP2_INVALID_SESSION',
  'ERR_SSL_WRONG_VERSION_NUMBER',
  'ERR_SSL_NO_APPLICATION_PROTOCOL',
])

const hopByHopHeaders = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
])

export function h2Headers(
  url: URL,
  method: string,
  headers: Record<string, string>,
): Record<string, string> {
  const out: Record<string, string> = {
    ':method': method,
    ':scheme': url.protocol.replace(':', ''),
    ':authority': url.host,
    ':path': rawWirePathOf(url) ?? `${url.pathname}${url.search}`,
  }
  const normalized = canonicalizeUniqueHeaders(headers, 'HTTP/2 headers')
  for (const [k, v] of Object.entries(normalized)) {
    if (k.startsWith(':') || hopByHopHeaders.has(k)) continue
    // Connection-specific header lists are illegal on HTTP/2.
    out[k] = v
  }
  return out
}

export function decompressStream(headers: IncomingHttpHeaders): {
  stream?: Duplex
  decompressed: boolean
} {
  const encoding = String(headers['content-encoding'] ?? '')
    .toLowerCase()
    .trim()
  if (encoding === 'gzip' || encoding === 'x-gzip')
    return { stream: createGunzip(), decompressed: true }
  if (encoding === 'deflate') return { stream: createInflate(), decompressed: true }
  if (encoding === 'br') return { stream: createBrotliDecompress(), decompressed: true }
  return { decompressed: false }
}

/** Capped, decompressed body of one HTTP response (shared by the H2 and proxied-H1 readers). */
export interface CappedResponseBody {
  body: string
  bodyBytes: number
  bodyTruncated: boolean
  headers: IncomingHttpHeaders
}

/** Wire + settle-once hooks for {@link readCappedResponseBody}; the caller owns settlement state. */
export interface CappedBodyRead {
  /** Raw wire stream (h2 stream or H1 `IncomingMessage`); emits `aborted` / `close` / `error`. */
  wire: NodeJS.ReadableStream
  headers: IncomingHttpHeaders
  cap: number
  /** Transport label used in the abort / premature-close errors. */
  label: string
  isDone: () => boolean
  /** True once the wire delivered its whole body (otherwise `close` is a premature-close failure). */
  wireComplete: () => boolean
  /** Stop reading the wire once the cap is hit. */
  cancelWire: () => void
  trackDecomp?: (stream: Duplex | undefined) => void
  /** Settle with the body; must mark the read done. */
  settle: (body: CappedResponseBody) => void
  fail: (err: unknown) => void
}

/**
 * Single bounded body reader for every Layer-1 transport (`R2-H-19`): decodes content-encoding, keeps at most `cap`
 * bytes (a cap hit settles `bodyTruncated: true` instead of failing), and fails closed on abort / premature close.
 */
export function readCappedResponseBody(read: CappedBodyRead): void {
  const { wire, headers, cap, label, isDone } = read
  const decomp = decompressStream(headers)
  read.trackDecomp?.(decomp.stream)
  const source: NodeJS.ReadableStream = decomp.stream ?? wire
  const chunks: Buffer[] = []
  let total = 0
  let truncated = false
  const fail = (err: unknown) => {
    if (isDone()) return
    decomp.stream?.destroy()
    read.fail(err)
  }
  const finish = () => {
    if (isDone()) return
    try {
      const outHeaders = cloneNullProtoHeaders(headers)
      if (decomp.decompressed) {
        delete outHeaders['content-encoding']
        delete outHeaders['content-length']
      }
      const body = Buffer.concat(chunks).toString('utf8')
      read.settle({ body, bodyBytes: total, bodyTruncated: truncated, headers: outHeaders })
    } catch (err) {
      fail(err)
    }
  }
  const finishOrFail = (err: unknown) => (truncated ? finish() : fail(err))
  if (decomp.stream) {
    pipeline(wire, decomp.stream, err => {
      if (err && !isDone()) finishOrFail(err)
    })
  }
  source.on('data', (chunk: Buffer) => {
    if (isDone()) return
    if (total + chunk.length <= cap) {
      chunks.push(chunk)
      total += chunk.length
      return
    }
    if (total < cap) chunks.push(chunk.subarray(0, cap - total))
    total = cap
    truncated = true
    decomp.stream?.destroy()
    try {
      read.cancelWire()
    } catch (err) {
      // The capped body is already complete; a wire that refuses cancellation only loses the tail it never needed.
      void err
    }
    finish()
  })
  source.once('end', finish)
  source.once('error', finishOrFail)
  if (source !== wire) wire.once('error', finishOrFail)
  wire.once('aborted', () => finishOrFail(new Error(`${label} aborted mid-body.`)))
  wire.once('close', () => {
    if (!truncated && !read.wireComplete()) fail(new Error(`${label} closed prematurely mid-body.`))
    else if (truncated) finish()
  })
}

/** Extract the response body from an h2 stream via the shared {@link readCappedResponseBody}. */
export function collectH2Body(
  stream: ClientHttp2Stream,
  headers: IncomingHttpHeaders,
  cap: number,
): Promise<CappedResponseBody> {
  return new Promise((resolve, reject) => {
    let settled = false
    readCappedResponseBody({
      wire: stream,
      headers,
      cap,
      label: 'HTTP/2 stream',
      isDone: () => settled,
      wireComplete: () => stream.readableEnded,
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

/** Conservative check that the failure happened before any request bytes were flushed. */
export function hasStartedH2(err: Error): boolean {
  const code = (err as NodeJS.ErrnoException).code ?? ''
  return !(
    code === 'ECONNREFUSED' ||
    code === 'ENOTFOUND' ||
    code === 'EHOSTUNREACH' ||
    code === 'ENETUNREACH' ||
    code === 'CERT_HAS_EXPIRED' ||
    code === 'DEPTH_ZERO_SELF_SIGNED_CERT' ||
    code === 'ERR_TLS_CERT_ALTNAME_INVALID'
  )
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

/** Resolve once the HTTP/2 session connects; reject on session error or caller abort. */
export function awaitH2Connect(session: ClientHttp2Session, signal: AbortSignal): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new Error('aborted'))
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    session.once('connect', () => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    })
    session.once('error', err => {
      signal.removeEventListener('abort', onAbort)
      reject(err)
    })
  })
}

/**
 * Canonical HTTP/2 request headers: caller headers, header-profile gap fill, then defaults.
 * The caller's content-type (or its absence) is sent unchanged; none is invented for a body.
 */
export function buildH2RequestHeaders(
  config: TransportConfig,
  options: { headers?: Record<string, string>; body?: string },
): Record<string, string> {
  const headers = canonicalizeUniqueHeaders({ ...(options.headers ?? {}) }, 'HTTP/2 headers')
  if (config.headerProfile?.userAgent && headers['user-agent'] === undefined) {
    headers['user-agent'] = config.headerProfile.userAgent
  }
  fillHeaderProfileGaps(headers, config.headerProfile)
  if (headers['user-agent'] === undefined) headers['user-agent'] = defaultUserAgent
  if (headers.accept === undefined) headers.accept = 'text/html, application/json;q=0.9, */*;q=0.1'
  if (headers['accept-encoding'] === undefined) headers['accept-encoding'] = 'gzip, deflate, br'
  return headers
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

/** True when an h2 attempt failed for a protocol-level reason (the origin should stay on HTTP/1.1). */
export function isH2ProtocolFailure(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException)?.code ?? ''
  return (
    err instanceof H2UnavailableError ||
    h2UnavailableCodes.has(code) ||
    /protocol error|NGHTTP2|ALPN/i.test((err as Error).message ?? '')
  )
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
