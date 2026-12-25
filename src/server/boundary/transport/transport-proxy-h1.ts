/**
 * Proxied HTTP/1.1 plumbing for the RequestBroker Layer-1 transport (split from `transport.ts`):
 * header preparation, tunnel/route selection through the configured egress proxy, and bounded
 * response-body collection. The raw HTTP request itself is still issued by `transport.ts`.
 */
import type { IncomingMessage } from 'node:http'
import type { Socket as NetSocket } from 'node:net'
import type { Duplex } from 'node:stream'
import type { PublicAddress, RawHttpResponse, TlsMetadata } from './broker.ts'
import { parseRawHeadersNullProto } from '../egress/gateway.ts'
import { rawHeaderCustody, rawWirePathOf } from '../egress/gateway-http1.ts'
import { applyHeaderProfile } from './transport-config.ts'
import type { EgressProxy, MtlsMaterial, TransportConfig } from './transport-config.ts'
import { readCappedResponseBody, withTransportDefaultHeaders } from './transport-h2.ts'
import type { ProfiledRequestHeaders } from './transport-h2.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { openStream } from './transport-socket.ts'

/**
 * Profile-merged request headers for a proxied HTTP/1.1 request, with defaults and body framing.
 * The caller's content-type (or its absence) is sent unchanged; none is invented for a body.
 */
export function buildProxyHttp1Headers(
  config: TransportConfig,
  options: { headers?: HeaderBag; body?: string | Buffer },
): ProfiledRequestHeaders {
  const headers = withTransportDefaultHeaders(
    applyHeaderProfile(config, { ...(options.headers ?? {}) }),
  )
  if (options.body !== undefined)
    headers['content-length'] = String(Buffer.byteLength(options.body))
  return headers
}

export type ProxyHttp1Route = {
  socket: NetSocket | undefined
  requestHost: string
  requestPort: number
  requestPath: string
  /** The only header a proxy route ever adds beside the request's own: plain-HTTP proxy credentials. */
  extraHeaders: { 'proxy-authorization'?: string }
}

/**
 * Pick the request line target for a proxied HTTP/1.1 request and, where needed, open the
 * CONNECT / SOCKS5 tunnel via `openStream` (TLS inside it for https targets). Mutates `headers.host` (the only header it writes).
 */
export async function openProxyHttp1Route(
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  proxy: EgressProxy,
  tlsAuth: { rejectUnauthorized: boolean; mtls: MtlsMaterial | undefined },
  headers: ProfiledRequestHeaders | { host?: string },
): Promise<ProxyHttp1Route> {
  const isHttps = url.protocol === 'https:'
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80
  const rawPath = rawWirePathOf(url)
  let socket: NetSocket | undefined
  let requestHost = proxy.host
  let requestPort = proxy.port
  let requestPath = rawPath ?? `${url.pathname}${url.search}`
  const extraHeaders: ProxyHttp1Route['extraHeaders'] = {}

  if (proxy.protocol === 'http:' && !isHttps) {
    // Plain HTTP through an HTTP proxy: absolute-form request line naming the PINNED IP (B5: the proxy never
    // re-resolves the hostname); the real hostname rides the `Host` header.
    const bare = stripBracketsAndZone(address.address)
    const pinnedOrigin = `http://${bare.includes(':') ? `[${bare}]` : bare}${port === 80 ? '' : `:${port}`}`
    requestPath = `${pinnedOrigin}${rawPath ?? `${url.pathname}${url.search}`}`
    headers.host = url.host
    if (proxy.authorization) extraHeaders['proxy-authorization'] = proxy.authorization
  } else {
    // Every tunnelled route rides the one tunnel primitive: CONNECT (TLS-wrapped to an https: proxy, so
    // Proxy-Authorization never crosses the wire in cleartext) or SOCKS5, then TLS inside for https targets.
    // An https: proxy with a plain-HTTP target fails closed there before any socket opens.
    socket = await openStream(url, address, signal, {
      rejectUnauthorized: tlsAuth.rejectUnauthorized,
      proxy,
      ...(tlsAuth.mtls ? { mtls: tlsAuth.mtls } : {}),
    })
    requestHost = isHttps ? url.hostname : address.address
    requestPort = port
    headers.host = url.host
  }
  return { socket, requestHost, requestPort, requestPath, extraHeaders }
}

/** Settlement hooks the facade's request promise lends to {@link readProxiedHttp1Response}. */
export type ProxiedHttp1ResponseContext = {
  methodName: string
  readBody: boolean | undefined
  cap: number
  wholeBodyMaxBytes: number | null
  tls: TlsMetadata | undefined
  egressIp: string | undefined
  isDone: () => boolean
  /** Mark the request settled and detach the abort listener (before building the result). */
  markDone: () => void
  trackDecomp: (stream: Duplex | undefined) => void
  resolve: (value: RawHttpResponse) => void
  fail: (err: unknown) => void
}

/** Collect a proxied HTTP/1.1 response (decompressed, capped at `ctx.cap` bytes) and settle it. */
export function readProxiedHttp1Response(
  res: IncomingMessage,
  ctx: ProxiedHttp1ResponseContext,
): void {
  const { methodName, cap, tls, egressIp, resolve, fail } = ctx
  const parsedHeaders = parseRawHeadersNullProto(res.rawHeaders)
  const headerCustody = rawHeaderCustody(res.rawHeaders, parsedHeaders)
  if (!(ctx.readBody ?? false) || methodName === 'HEAD') {
    if (!ctx.isDone()) {
      ctx.markDone()
      resolve({
        status: res.statusCode ?? 0,
        headers: parsedHeaders,
        body: '',
        rawBytes: Buffer.alloc(0),
        bodyBytes: 0,
        bodyTruncated: false,
        ...headerCustody,
        tls,
        ...(egressIp ? { egressIp } : {}),
      })
    }
    res.destroy()
    return
  }
  readCappedResponseBody({
    wire: res,
    exchange: { method: methodName, status: res.statusCode ?? 0 },
    headers: parsedHeaders,
    cap,
    wholeBodyMaxBytes: ctx.wholeBodyMaxBytes,
    label: 'Proxied HTTP/1.1 response',
    isDone: () => ctx.isDone(),
    wireComplete: () => res.complete,
    cancelWire: () => res.destroy(),
    trailers: () => res.trailers,
    trackDecomp: stream => ctx.trackDecomp(stream),
    settle: read => {
      ctx.markDone()
      resolve({
        status: res.statusCode ?? 0,
        ...read,
        ...headerCustody,
        tls,
        ...(egressIp ? { egressIp } : {}),
      })
    },
    fail,
  })
}
