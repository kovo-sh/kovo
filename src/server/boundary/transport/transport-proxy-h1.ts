/**
 * Proxied HTTP/1.1 plumbing for the RequestBroker Layer-1 transport (split from `transport.ts`):
 * header preparation, tunnel/route selection through the configured egress proxy, and bounded
 * response-body collection. The raw HTTP request itself is still issued by `transport.ts`.
 */
import type { IncomingMessage } from 'node:http'
import type { Socket as NetSocket } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import type { Duplex } from 'node:stream'
import type { PublicAddress, RawHttpResponse, TlsMetadata } from './broker.ts'
import { parseRawHeadersNullProto } from '../egress/gateway.ts'
import { rawHeaderCustody, rawWirePathOf } from '../egress/gateway-http1.ts'
import { applyHeaderProfile, defaultUserAgent, TransportConfigError } from './transport-config.ts'
import type { EgressProxy, MtlsMaterial, TransportConfig } from './transport-config.ts'
import { readCappedResponseBody } from './transport-h2.ts'
import {
  connectTcp,
  destroyOnHandshakeFailure,
  httpProxyTunnel,
  socks5Tunnel,
  tlsOptions,
  waitForTls,
} from './transport-socket.ts'

/**
 * Profile-merged request headers for a proxied HTTP/1.1 request, with defaults and body framing.
 * The caller's content-type (or its absence) is sent unchanged; none is invented for a body.
 */
export function buildProxyHttp1Headers(
  config: TransportConfig,
  options: { headers?: Record<string, string>; body?: string },
): Record<string, string> {
  const headers = applyHeaderProfile(config, { ...(options.headers ?? {}) })
  if (headers['user-agent'] === undefined) headers['user-agent'] = defaultUserAgent
  if (headers.accept === undefined) headers.accept = 'text/html, application/json;q=0.9, */*;q=0.1'
  if (headers['accept-encoding'] === undefined) headers['accept-encoding'] = 'gzip, deflate, br'
  if (options.body !== undefined)
    headers['content-length'] = String(Buffer.byteLength(options.body))
  return headers
}

export type ProxyHttp1Route = {
  socket: NetSocket | undefined
  requestHost: string
  requestPort: number
  requestPath: string
  extraHeaders: Record<string, string>
}

/**
 * Pick the request line target for a proxied HTTP/1.1 request and, where needed, open the
 * CONNECT / SOCKS5 tunnel (TLS inside it for https targets). Mutates `headers.host`.
 */
export async function openProxyHttp1Route(
  url: URL,
  address: PublicAddress,
  signal: AbortSignal,
  proxy: EgressProxy,
  tlsAuth: { rejectUnauthorized: boolean; mtls: MtlsMaterial | undefined },
  headers: Record<string, string>,
): Promise<ProxyHttp1Route> {
  const isHttps = url.protocol === 'https:'
  const port = url.port ? Number(url.port) : isHttps ? 443 : 80
  const rawPath = rawWirePathOf(url)
  let socket: NetSocket | undefined
  let requestHost = proxy.host
  let requestPort = proxy.port
  let requestPath = rawPath ?? `${url.pathname}${url.search}`
  let extraHeaders: Record<string, string> = {}

  if (isHttps) {
    // CONNECT tunnel (HTTP proxy) or SOCKS5 tunnel, then TLS inside it.
    const raw = await connectTcp(proxy.host, proxy.port, signal)
    socket =
      proxy.protocol === 'socks5:'
        ? await socks5Tunnel(raw, { port, address: address.address }, proxy, signal)
        : await httpProxyTunnel(raw, { address: address.address, port }, proxy, signal)
    const tunnel = socket
    const tlsSocket = tlsConnect(tlsOptions(url, tlsAuth.rejectUnauthorized, tlsAuth.mtls, tunnel))
    await destroyOnHandshakeFailure(tunnel, () => waitForTls(tlsSocket, signal))
    socket = tlsSocket
    requestHost = url.hostname
    requestPort = port
    headers.host = url.host
  } else if (proxy.protocol === 'http:') {
    // Plain HTTP through an HTTP proxy: absolute-form request line naming the PINNED IP (B5: the proxy never
    // re-resolves the hostname); the real hostname rides the `Host` header.
    const bare = address.address.replace(/^\[|\]$/g, '').split('%', 1)[0]!
    const pinnedOrigin = `http://${bare.includes(':') ? `[${bare}]` : bare}${port === 80 ? '' : `:${port}`}`
    requestPath = `${pinnedOrigin}${rawPath ?? `${url.pathname}${url.search}`}`
    headers.host = url.host
    if (proxy.authorization) extraHeaders['proxy-authorization'] = proxy.authorization
  } else if (proxy.protocol === 'https:') {
    // Fail closed: an HTTPS proxy needs a CONNECT tunnel, which we only implement for TLS
    // targets. Silently sending plaintext to the proxy would leak the request outside it.
    throw new TransportConfigError('HTTPS egress proxy requires an https:// target')
  } else {
    const raw = await connectTcp(proxy.host, proxy.port, signal)
    socket = await socks5Tunnel(raw, { port, address: address.address }, proxy, signal)
    requestHost = address.address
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
    headers: parsedHeaders,
    cap,
    label: 'Proxied HTTP/1.1 response',
    isDone: () => ctx.isDone(),
    wireComplete: () => res.complete,
    cancelWire: () => res.destroy(),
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
