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
import { rawWirePathOf, readCappedResponseBody } from '../egress/gateway-http1.ts'
import type { CappedResponseBody } from '../egress/gateway-http1.ts'
import {
  canonicalizeUniqueHeaders,
  defaultUserAgent,
  fillHeaderProfileGaps,
} from './transport-config.ts'
import type { TransportConfig } from './transport-config.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

// The one shared lossless capped reader lives in the egress layer (egress never imports transport).
export { readCappedResponseBody } from '../egress/gateway-http1.ts'
export type { CappedResponseBody } from '../egress/gateway-http1.ts'

// ---------------------------------------------------------------------------
// HTTP/2 transport
// ---------------------------------------------------------------------------

/**
 * Typed wire failure stamped by the transport producers (dial / read / deadline) and the ALPN seam. Consumers
 * classify on this tag, `error.name`, and closed `error.code` sets only — never on message prose.
 */
export type WireFailureKind =
  | 'connect_timeout'
  | 'headers_timeout'
  | 'body_timeout'
  | 'deadline_abort'
  | 'h2_unavailable'
/** The wire phase an abort interrupted: the TCP/TLS/proxy dial, the wait for response headers, or the body read. */
export type WirePhase = 'connect' | 'headers' | 'body'

const WIRE_FAILURE_KINDS: readonly WireFailureKind[] = [
  'connect_timeout',
  'headers_timeout',
  'body_timeout',
  'deadline_abort',
  'h2_unavailable',
]
const PHASE_TIMEOUT: Readonly<Record<WirePhase, WireFailureKind>> = {
  connect: 'connect_timeout',
  headers: 'headers_timeout',
  body: 'body_timeout',
}

/** Stamp a non-enumerable `wireFailure` on an extensible error object (first stamp wins); returns `err` unchanged. */
export function stampWireFailure<T>(err: T, kind: WireFailureKind): T {
  if (
    typeof err === 'object' &&
    err !== null &&
    Object.isExtensible(err) &&
    !Object.hasOwn(err, 'wireFailure')
  ) {
    Object.defineProperty(err, 'wireFailure', {
      value: kind,
      enumerable: false,
      configurable: true,
      writable: false,
    })
  }
  return err
}

/**
 * The abort reason of `signal`, stamped for `phase`: a deadline clock (`AbortSignal.timeout` -> `TimeoutError`) is that
 * phase's timeout; any other abort (caller / run cancel) is `deadline_abort`.
 */
export function wireAbortReason(signal: AbortSignal, phase: WirePhase): unknown {
  const reason: unknown = signal.reason ?? new Error('aborted')
  const name =
    typeof reason === 'object' && reason !== null ? (reason as { name?: unknown }).name : undefined
  return stampWireFailure(reason, name === 'TimeoutError' ? PHASE_TIMEOUT[phase] : 'deadline_abort')
}

/** The typed wire failure carried directly by `err` (no `cause` walk), or null when unstamped. */
export function wireFailureOf(err: unknown): WireFailureKind | null {
  if (typeof err !== 'object' || err === null) return null
  const v = (err as { wireFailure?: unknown }).wireFailure
  return WIRE_FAILURE_KINDS.find(k => k === v) ?? null
}

export class H2UnavailableError extends Error {
  static {
    brandAcrossModuleCopies(this, 'H2UnavailableError')
  }

  readonly safeToRetry: boolean
  readonly wireFailure: WireFailureKind = 'h2_unavailable'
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

export function h2Headers(url: URL, method: string, headers: HeaderBag): OutgoingHttpHeaders {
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
    ':path': rawWirePathOf(url) ?? `${url.pathname}${url.search}`,
    ...Object.fromEntries(fields),
  }
}

/**
 * Extract the response body from an h2 stream via the shared {@link readCappedResponseBody} (a `text/event-stream`
 * stream settles through its bounded SSE capture and is cancelled with `NGHTTP2_CANCEL` on a budget cut).
 */
export function collectH2Body(
  stream: ClientHttp2Stream,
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
    const onAbort = () => reject(wireAbortReason(signal, 'connect'))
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

declare const profiledRequestHeadersBrand: unique symbol

/**
 * An outbound Layer-1 request header section: the caller's headers after header-profile gap fill plus the transport
 * defaults (`user-agent`, `accept-encoding`; never `accept`: the broker records the caller's negotiation plane, so an
 * absent `Accept` stays absent on the wire, COUNCIL-ARM-IDENTITY W0-NEG c60-54db0bb06b). Minted only by
 * {@link withTransportDefaultHeaders}, so a raw caller bag cannot reach an HTTP/2 or proxied HTTP/1.1 dial as a profiled
 * section. The route may still set fields it computes itself (`host`, `content-length`).
 */
export type ProfiledRequestHeaders = Record<string, string> & {
  readonly [profiledRequestHeadersBrand]: true
}

/** Mint a {@link ProfiledRequestHeaders} copy of an already profile-filled header plane, adding the transport defaults. */
export function withTransportDefaultHeaders(profiled: HeaderBag): ProfiledRequestHeaders {
  const headers: Record<string, string> = { ...(profiled ?? {}) }
  if (headers['user-agent'] === undefined) headers['user-agent'] = defaultUserAgent
  if (headers['accept-encoding'] === undefined) headers['accept-encoding'] = 'gzip, deflate, br'
  return headers as ProfiledRequestHeaders
}

/**
 * Canonical HTTP/2 request headers: caller headers, header-profile gap fill, then defaults.
 * The caller's content-type (or its absence) is sent unchanged; none is invented for a body.
 */
export function buildH2RequestHeaders(
  config: TransportConfig,
  options: { headers?: HeaderBag; body?: string | Buffer },
): ProfiledRequestHeaders {
  const headers = canonicalizeUniqueHeaders({ ...(options.headers ?? {}) }, 'HTTP/2 headers')
  if (config.headerProfile?.userAgent && headers['user-agent'] === undefined) {
    headers['user-agent'] = config.headerProfile.userAgent
  }
  fillHeaderProfileGaps(headers, config.headerProfile)
  return withTransportDefaultHeaders(headers)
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
