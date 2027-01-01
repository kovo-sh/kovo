/**
 * Layer-1 transport for the RequestBroker.
 *
 * Everything in this module is transport *plumbing* only: the broker keeps sole authority over
 * scope, approvals, redaction, DNS pinning and circuit breakers, and calls these primitives only
 * after a request has passed the same preflight as the legacy HTTP/1.1 path. Nothing here can
 * reach an origin the broker did not already authorize.
 *
 * Capabilities, all opt-in:
 *   - HTTP/2 (h2 / h2c) with per-(origin, pinned-address, TLS verification) connection pooling and an
 *     HTTP/1.1 fallback when the peer cannot speak h2. The fallback is decided before the request is
 *     submitted: a request that reached the wire is never sent a second time.
 *   - Egress through a corporate HTTP(S) CONNECT proxy or a SOCKS5 proxy, mTLS client
 *     certificates, and an authorized User-Agent/header profile.
 *   - A turn-aware WebSocket session helper (awaited frames, continuation reassembly, cookies).
 */
import { request as httpRequest } from 'node:http'
import { connect as http2Connect } from 'node:http2'
import type { ClientHttp2Session, ClientHttp2Stream } from 'node:http2'
import type { Socket as NetSocket } from 'node:net'
import { TLSSocket } from 'node:tls'
import type { DetailedPeerCertificate } from 'node:tls'
import type { PublicAddress, RawHttpResponse, TlsMetadata, Transport } from './broker.ts'
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { TARGET_LOAD_POLICY_DEFAULTS } from '../../target-load-policy.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../../run-safety-budgets.ts'
import { stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import { socketEgressIp } from '../egress/gateway.ts'
import { globalKillSwitch } from '../../kill-switch.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import {
  applyHeaderProfile,
  crlf,
  finalizeRequestHead,
  loadMtls,
  normalizeHeaderProfile,
  normalizeProxy,
  parseBooleanFlag,
  parseHeaderProfileFile,
  TransportConfigError,
} from './transport-config.ts'
import type { EgressProxy, HeaderProfile, TransportConfig } from './transport-config.ts'
import {
  awaitH2Connect,
  closeAllSessions,
  collectH2Body,
  evictOldestSessions,
  h2Headers,
  H2UnavailableError,
  isH2ProtocolFailure,
  normalizeH2ResponseHeaders,
  watchH2EndStream,
} from './transport-h2.ts'
import type { Http2PoolEntry } from './transport-h2.ts'
import { exchangeHttp1, originFormOf, rawHeaderCustody, urlDialPort } from '../egress/gateway-http1.ts'
import type { ResponseWireCustody } from '../egress/gateway-types.ts'
import {
  connectTcp,
  openPinnedWireStream,
  stampWireFailure,
  wireAbortReason,
  wireFailureOf,
  withEgressFloor,
} from '../egress/wire-stream.ts'
import { attachRefCountedWaiter } from '../../core/async/ref-counted-flight.ts'
import type { RefCountedFlight, RefCountedWaiterPolicy } from '../../core/async/ref-counted-flight.ts'

// Split modules (behavior-identical re-exports; this file stays the public entry point).
export { defaultUserAgent, TransportConfigError } from './transport-config.ts'
export type { EgressProxy, HeaderProfile, MtlsMaterial, TransportConfig } from './transport-config.ts'
export { H2UnavailableError } from './transport-h2.ts'
export { WebSocketSession } from './transport-websocket.ts'
export type { WsAssembledMessage, WsSessionOptions } from './transport-websocket.ts'

/**
 * Resolve transport configuration from the environment plus explicit overrides.
 * Invalid configuration throws `TransportConfigError` — never silently downgrades.
 */
export function resolveTransportConfig(
  env: Record<string, string | undefined> = process.env,
  overrides: Partial<TransportConfig> = {},
): TransportConfig {
  const envHttp2 = parseBooleanFlag(env.KOVO_HTTP2, 'KOVO_HTTP2')
  const proxyRaw = env.KOVO_EGRESS_PROXY
  const proxy = proxyRaw ? normalizeProxy(proxyRaw) : undefined
  const mtls = loadMtls(env)

  let headerProfile: HeaderProfile | undefined
  if (env.KOVO_UA_PROFILE) {
    headerProfile = parseHeaderProfileFile(env.KOVO_UA_PROFILE)
  }
  if (env.KOVO_USER_AGENT !== undefined) {
    if (env.KOVO_USER_AGENT.trim() === '') {
      throw new TransportConfigError('KOVO_USER_AGENT must not be empty')
    }
    if (crlf.test(env.KOVO_USER_AGENT)) {
      throw new TransportConfigError('KOVO_USER_AGENT contains CR/LF/NUL')
    }
    headerProfile = { ...(headerProfile ?? { headers: new Map<string, string>() }), userAgent: env.KOVO_USER_AGENT }
  }
  if (env.KOVO_AUTHORIZED_HEADERS) {
    let parsed: unknown
    try {
      parsed = JSON.parse(env.KOVO_AUTHORIZED_HEADERS)
    } catch (err) {
      throw new TransportConfigError(`KOVO_AUTHORIZED_HEADERS is not valid JSON: ${(err as Error).message}`)
    }
    const fromEnv = normalizeHeaderProfile(parsed, 'KOVO_AUTHORIZED_HEADERS')
    headerProfile = {
      ...(headerProfile?.userAgent ? { userAgent: headerProfile.userAgent } : {}),
      headers: new Map([...(headerProfile?.headers ?? []), ...fromEnv.headers]),
    }
    if (!headerProfile.userAgent && fromEnv.userAgent) headerProfile.userAgent = fromEnv.userAgent
  }

  const effectiveProxy = overrides.proxy ?? proxy
  const effectiveMtls = overrides.mtls ?? mtls
  const effectiveHeaderProfile = overrides.headerProfile ?? headerProfile
  return {
    http2: overrides.http2 ?? envHttp2 ?? false,
    ...(effectiveProxy ? { proxy: effectiveProxy } : {}),
    ...(effectiveMtls ? { mtls: effectiveMtls } : {}),
    ...(effectiveHeaderProfile ? { headerProfile: effectiveHeaderProfile } : {}),
    ...(overrides.http2MaxSessions !== undefined ? { http2MaxSessions: overrides.http2MaxSessions } : {}),
  }
}

// ---------------------------------------------------------------------------
// TLS metadata (shared with the broker)
// ---------------------------------------------------------------------------

export function certObjectToRecord(obj: unknown): Record<string, string> {
  if (!obj || typeof obj !== 'object') return {}
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (typeof v === 'string') out.set(k, v.slice(0, 256))
    else if (Array.isArray(v)) out.set(k, v.map(String).join(', ').slice(0, 256))
  }
  return Object.fromEntries(out)
}

export function hostnameMatchesPattern(hostname: string, pattern: string): boolean {
  const h = hostname.toLowerCase()
  const p = pattern.toLowerCase()
  if (p === h) return true
  if (p.startsWith('*.')) {
    const suffix = p.slice(1) // ".example.com"
    const rest = h.slice(0, -suffix.length)
    return h.endsWith(suffix) && rest.length > 0 && !rest.includes('.')
  }
  return false
}

export function extractTlsMetadata(socket: TLSSocket, hostname: string): TlsMetadata {
  const protocol = socket.getProtocol() ?? null
  const cipherObj = socket.getCipher()
  const cipher = cipherObj?.name ?? null
  const cert = socket.getPeerCertificate(false) as DetailedPeerCertificate | Record<string, never>
  const hasCert = Boolean(cert && Object.keys(cert).length > 0)
  const subject = hasCert ? certObjectToRecord(cert.subject) : {}
  const issuer = hasCert ? certObjectToRecord(cert.issuer) : {}
  const rawSans = hasCert && typeof cert.subjectaltname === 'string' ? cert.subjectaltname : ''
  const sans = rawSans
    .split(',')
    .map(entry => entry.trim())
    .filter(Boolean)
    .map(entry => entry.replace(/^(?:DNS|IP Address):/i, '').trim())
    .slice(0, 64)
  const validFrom = hasCert && typeof cert.valid_from === 'string' ? cert.valid_from : null
  const validTo = hasCert && typeof cert.valid_to === 'string' ? cert.valid_to : null
  const expiryMs = validTo ? Date.parse(validTo) : NaN
  const daysUntilExpiry = Number.isFinite(expiryMs)
    ? Math.floor((expiryMs - Date.now()) / (24 * 60 * 60 * 1000))
    : null
  const expired = Number.isFinite(expiryMs) ? expiryMs < Date.now() : false
  const cn = subject.CN
  const hostnameMatchesSan = sans.length > 0
    ? sans.some(san => hostnameMatchesPattern(hostname, san))
    : Boolean(cn && hostnameMatchesPattern(hostname, cn))
  const weakProtocol = Boolean(protocol && /^(?:SSLv|TLSv1(?:\.0|\.1)?$)/i.test(protocol))
  return {
    protocol,
    cipher,
    authorized: Boolean(socket.authorized),
    authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
    subject,
    issuer,
    sans,
    validFrom,
    validTo,
    fingerprint256: hasCert && typeof cert.fingerprint256 === 'string' ? cert.fingerprint256 : null,
    serialNumber: hasCert && typeof cert.serialNumber === 'string' ? cert.serialNumber : null,
    daysUntilExpiry,
    expired,
    hostnameMatchesSan,
    weakProtocol,
  }
}

export type HttpTransportOptions = {
  method?: string
  headers?: NonNullable<HeaderBag>
  body?: string | Buffer
  maxBodyBytes?: number
  /** Also deliver a body past `maxBodyBytes` whole (`RawHttpResponse.wholeBytes`), up to this many bytes. */
  wholeBodyMaxBytes?: number
  readBody?: boolean
  rejectUnauthorized?: boolean
  /** H-2: Tenant namespace for per-tenant kill-switch checks. */
  tenantId?: string | null
  /** H-2: Optional kill-switch instance. */
  killSwitch?: GlobalKillSwitch
  /** The admission-approved verbatim request-target of this one hop; absent = the URL's own path. */
  rawPath?: string
}

export type HttpTransport = Transport & { close: () => void }

/** How one HTTP/1.1 request leaves the host. */
export type Http1Route =
  /** No proxy and no client certificate to present: the pinned direct dial. */
  | { readonly kind: 'direct' }
  /** Plain HTTP through an `http:` proxy: an absolute-form request on the proxy connection itself. */
  | { readonly kind: 'forward_proxy'; readonly proxy: EgressProxy; readonly requestPath: string }
  /** Over an opened wire: a proxy tunnel, or a direct TLS stream presenting the client certificate. */
  | { readonly kind: 'wire_stream'; readonly requestPath: string }

/**
 * A configured proxy or (for TLS targets) mTLS client certificate must ride every HTTP/1.1 request: the cert-less,
 * proxy-less direct dial would silently downgrade either one, so a combination no route carries throws instead.
 */
export function http1RouteOf(
  url: URL,
  address: Pick<PublicAddress, 'address'>,
  config: Pick<TransportConfig, 'proxy' | 'mtls'>,
  rawPath?: string,
): Http1Route {
  const { proxy } = config
  const isHttps = url.protocol === 'https:'
  const originForm = originFormOf(url, rawPath)
  if (proxy === undefined && !(config.mtls && isHttps)) return { kind: 'direct' }
  if (proxy === undefined || isHttps || proxy.protocol === 'socks5:') {
    return { kind: 'wire_stream', requestPath: originForm }
  }
  if (proxy.protocol === 'https:') {
    throw new TransportConfigError(
      `egress proxy ${proxy.protocol} cannot transport ${url.protocol} targets`,
    )
  }
  // Absolute form naming the PINNED IP (B5: the proxy never re-resolves the hostname); the name rides `Host`.
  const bare = stripBracketsAndZone(address.address)
  const port = urlDialPort(url)
  const pinnedOrigin = `http://${bare.includes(':') ? `[${bare}]` : bare}${port === 80 ? '' : `:${port}`}`
  return { kind: 'forward_proxy', proxy, requestPath: `${pinnedOrigin}${originForm}` }
}

/** Origins that recently failed to speak h2. The downgrade is a wait, not a verdict: once it lapses, h2 is probed again. */
class H2DowngradeWaits {
  readonly #runtime: HostRuntime
  readonly #until = new Map<string, number>()

  constructor(runtime: HostRuntime) {
    this.#runtime = runtime
  }

  /** Note a failed h2 attempt: a protocol failure sends the origin's next requests over HTTP/1.1. */
  noteFailure(key: string, err: unknown): void {
    if (!isH2ProtocolFailure(err)) return
    this.#until.set(key, this.#runtime.monotonicNow() + TARGET_LOAD_POLICY_DEFAULTS.circuitBackoffMaxMs)
  }

  admitsH2(key: string): boolean {
    const until = this.#until.get(key)
    if (until === undefined) return true
    if (this.#runtime.monotonicNow() < until) return false
    this.#until.delete(key)
    return true
  }

  clear(): void {
    this.#until.clear()
  }
}

const downgradeKeyOf = (url: URL, address: PublicAddress): string => `${url.origin}\0${address.address}`

/** The registered broker body ceiling, on every Layer-1 route. */
const bodyCapOf = (options: HttpTransportOptions): number =>
  Math.min(options.maxBodyBytes ?? BROKER_RESPONSE_BODY_HARD_MAX_BYTES, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)

/** Write the request body on an opened h2 `stream` and settle its response. */
function exchangeH2(
  url: URL,
  method: string,
  signal: AbortSignal,
  options: HttpTransportOptions,
  { session, stream }: { session: ClientHttp2Session; stream: ClientHttp2Stream },
): Promise<RawHttpResponse> {
  return new Promise<RawHttpResponse & ResponseWireCustody>((resolve, reject) => {
    let phase: 'headers' | 'body' | 'settled' = 'headers'
    const endStreamSeen = watchH2EndStream(stream) // before any response frame can arrive
    const tls = session.socket instanceof TLSSocket ? extractTlsMetadata(session.socket, url.hostname) : undefined
    const egressIp = socketEgressIp(session.socket), egress = egressIp ? { egressIp } : {} // real socket, never a fallback
    const finish = () => {
      phase = 'settled'
      signal.removeEventListener('abort', onAbort)
    }
    const fail = (err: unknown) => {
      if (phase === 'settled') return
      finish()
      reject(err)
    }
    const onAbort = () => {
      stream.close(8 /* NGHTTP2_CANCEL */)
      if (phase !== 'settled') fail(wireAbortReason(signal, phase))
    }
    signal.addEventListener('abort', onAbort, { once: true })

    stream.once('response', (rawHeaders, _flags, rawPairs) => {
      if (phase === 'settled') return
      try {
        phase = 'body'
        const status = Number(rawHeaders[':status'] ?? 0)
        const headers = normalizeH2ResponseHeaders(rawHeaders)
        const custody = { ...rawHeaderCustody(rawPairs, headers), tls, ...egress }
        if (!(options.readBody ?? false)) {
          finish()
          resolve({ status, headers, body: '', rawBytes: Buffer.alloc(0), bodyBytes: 0, bodyTruncated: false, ...custody })
          stream.close(8 /* NGHTTP2_CANCEL */)
          return
        }
        const whole = options.wholeBodyMaxBytes ?? null
        collectH2Body(stream, endStreamSeen, { method, status }, headers, bodyCapOf(options), whole).then(read => {
          if (phase === 'settled') return
          finish()
          resolve({ status, ...read, ...custody }) // every field forwarded: H2 matches H1
        }, fail)
      } catch (err) {
        fail(err)
      }
    })
    // Stays attached: a late stream error after settlement must never escape as an uncaught 'error'. Past the headers the
    // body reader owns every wire failure, a reset and a clean RST_STREAM(NO_ERROR) or GOAWAY close alike.
    stream.on('error', err => {
      if (phase === 'headers') fail(err)
    })
    stream.once('close', () => {
      if (phase === 'headers') {
        const message = 'HTTP/2 stream closed before its response headers.'
        fail(stampWireFailure(new Error(message), 'h2_stream_closed_before_headers'))
      }
    })

    if (signal.aborted) return onAbort() // between the submission and this listener
    if (options.body !== undefined && options.body !== '') stream.write(options.body)
    stream.end()
  })
}

/**
 * Build the broker's default transport: HTTP/2 when enabled, falling back to HTTP/1.1 (the supplied direct dial, or the
 * proxy / mTLS wire) for a peer that cannot speak it. Scope/approval/redaction all happen in the broker *before* this
 * function is called, so every route shares the exact same preflight; the egress floor is enforced here for all of them.
 */
export function createHttpTransport(config: TransportConfig, fallback: Transport, runtime: HostRuntime): HttpTransport {
  const sessions = new Map<string, Http2PoolEntry>()
  const unavailable = new H2DowngradeWaits(runtime)
  const maxSessions = Math.max(1, Math.min(config.http2MaxSessions ?? 8, 64))
  const wireRoute = { proxy: config.proxy ?? null, mtls: config.mtls ?? null }

  const pendingSessions = new Map<string, RefCountedFlight<ClientHttp2Session>>()
  const sessionWaiterPolicy: RefCountedWaiterPolicy = {
    canAbort: () => true,
    abortReason: waiterSignal => wireAbortReason(waiterSignal, 'connect'),
  }

  const openSession = async (
    url: URL,
    address: PublicAddress,
    signal: AbortSignal,
    rejectUnauthorized: boolean,
    key: string,
  ): Promise<ClientHttp2Session> => {
    const alpn = url.protocol === 'https:' ? ['h2', 'http/1.1'] : null
    const socket = await openPinnedWireStream(url, address, signal, { ...wireRoute, rejectUnauthorized, alpn })
    if (alpn && !(socket instanceof TLSSocket && socket.alpnProtocol === 'h2')) {
      socket.destroy()
      throw new H2UnavailableError('peer did not negotiate h2 via ALPN')
    }
    const session = http2Connect(url.origin, {
      createConnection: () => socket as NetSocket,
      settings: { enablePush: false },
    })
    const entry: Http2PoolEntry = { session, key, authority: url.origin, lastUsed: Date.now(), socket }
    const forget = () => {
      if (sessions.get(key) === entry) sessions.delete(key)
    }
    session.once('close', forget)
    session.on('error', forget) // stays attached: an idle pooled session may fail more than once
    session.once('goaway', forget)
    try {
      await awaitH2Connect(session, signal)
      if (signal.aborted) throw wireAbortReason(signal, 'connect')
    } catch (err) {
      session.destroy()
      socket.destroy()
      throw err
    }
    // Pooled only once usable: until then every caller joins the one pending flight, whose abort rules protect them.
    if (!session.closed && !session.destroyed) {
      sessions.set(key, entry)
      evictOldestSessions(sessions, maxSessions)
    }
    return session
  }

  const getSession = async (
    url: URL,
    address: PublicAddress,
    signal: AbortSignal,
    rejectUnauthorized: boolean,
  ): Promise<ClientHttp2Session> => {
    // Proxy and client certificate are fixed per transport; certificate verification is per request, and a session
    // opened without it must never serve a request that asked for it.
    const key = `${url.origin}\0${address.address}\0${rejectUnauthorized ? 'verified' : 'unverified'}`
    const existing = sessions.get(key)
    if (existing && !existing.session.closed && !existing.session.destroyed) {
      existing.lastUsed = Date.now()
      return existing.session
    }
    if (existing) sessions.delete(key)
    // Single-flight: a synchronized burst shares one dial on a flight-owned controller. Each caller is a ref-counted
    // waiter, so one caller's abort detaches only that caller; the dial aborts once every waiter detached.
    if (signal.aborted) throw wireAbortReason(signal, 'connect')
    const pending = pendingSessions.get(key)
    if (pending && !pending.controller.signal.aborted) return attachRefCountedWaiter(pending, signal, sessionWaiterPolicy)
    const controller = new AbortController()
    const flight: RefCountedFlight<ClientHttp2Session> = {
      controller,
      waiters: 0,
      promise: openSession(url, address, controller.signal, rejectUnauthorized, key).finally(() => {
        if (pendingSessions.get(key) === flight) pendingSessions.delete(key)
      }),
    }
    pendingSessions.set(key, flight)
    return attachRefCountedWaiter(flight, signal, sessionWaiterPolicy)
  }

  /** The request submitted on an h2 stream, or `null` when h2 is not to be had here and nothing was sent. */
  const submitH2 = async (
    url: URL,
    address: PublicAddress,
    method: string,
    signal: AbortSignal,
    options: HttpTransportOptions,
  ): Promise<{ session: ClientHttp2Session; stream: ClientHttp2Stream } | null> => {
    const key = downgradeKeyOf(url, address)
    // An http: proxy carries plain-HTTP targets in absolute form, which has no h2 equivalent.
    if (!config.http2 || (config.proxy && url.protocol === 'http:') || !unavailable.admitsH2(key)) return null
    const headers = h2Headers(url, method, finalizeRequestHead(config, options.headers), options.rawPath)
    try {
      const session = await getSession(url, address, signal, options.rejectUnauthorized ?? true)
      if (signal.aborted) throw wireAbortReason(signal, 'headers')
      return { session, stream: session.request(headers, { endStream: false }) }
    } catch (err) {
      // An abort (this caller's, or `close()` ending the shared dial) is an answer, not a missing protocol.
      if (signal.aborted || wireFailureOf(err) === 'deadline_abort') throw err
      unavailable.noteFailure(key, err)
      return null
    }
  }

  const sendHttp1 = async (
    url: URL,
    address: PublicAddress,
    method: string,
    signal: AbortSignal,
    options: HttpTransportOptions,
  ): Promise<RawHttpResponse> => {
    const route = http1RouteOf(url, address, config, options.rawPath)
    if (route.kind === 'direct') {
      return fallback(url, address, signal, { ...options, headers: applyHeaderProfile(config, options.headers) })
    }
    const headers = finalizeRequestHead(config, options.headers)
    headers.host = url.host
    if (options.body !== undefined) headers['content-length'] = String(Buffer.byteLength(options.body))
    if (route.kind === 'forward_proxy' && route.proxy.authorization) {
      headers['proxy-authorization'] = route.proxy.authorization
    }
    const rejectUnauthorized = options.rejectUnauthorized ?? true
    const socket = route.kind === 'forward_proxy'
      ? await connectTcp(route.proxy.host, route.proxy.port, signal)
      : await openPinnedWireStream(url, address, signal, { ...wireRoute, rejectUnauthorized, alpn: null })
    if (signal.aborted) socket.destroy() // the exchange rejects before it takes the socket over
    return exchangeHttp1<TlsMetadata>({
      open: onResponse =>
        httpRequest({ createConnection: () => socket, path: route.requestPath, method, headers, signal }, onResponse),
      method,
      body: options.body,
      signal,
      abortReason: wireAbortReason,
      read: (options.readBody ?? false)
        ? { kind: 'capture', cap: bodyCapOf(options), wholeBodyMaxBytes: options.wholeBodyMaxBytes ?? null }
        : { kind: 'skip' },
      tlsOf: tlsSocket => extractTlsMetadata(tlsSocket, url.hostname),
      pinned: config.proxy === undefined ? [address] : null, // a tunnel's peer is its proxy
      label: 'Proxied or mTLS HTTP/1.1 response',
    })
  }

  const transport = ((
    url: URL,
    address: PublicAddress,
    callerSignal: AbortSignal,
    options: HttpTransportOptions = {},
  ): Promise<RawHttpResponse> => {
    const method = (options.method ?? 'GET').toUpperCase()
    const floor = {
      ks: options.killSwitch ?? globalKillSwitch,
      tenantId: options.tenantId ?? null,
      address: address.address,
      signal: callerSignal,
    }
    return withEgressFloor(floor, async signal => {
      const submitted = await submitH2(url, address, method, signal, options)
      if (submitted === null) return sendHttp1(url, address, method, signal, options)
      try {
        return await exchangeH2(url, method, signal, options, submitted)
      } catch (err) {
        // The request may have reached the target, so it is reported failed, never sent again over HTTP/1.1.
        unavailable.noteFailure(downgradeKeyOf(url, address), err)
        throw err
      }
    })
  }) as unknown as HttpTransport

  transport.close = () => {
    unavailable.clear()
    for (const { controller } of pendingSessions.values()) controller.abort(new Error('HTTP transport closed.'))
    closeAllSessions(sessions)
  }
  return transport
}
