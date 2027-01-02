/**
 * The one way a Kovo wire is opened (`boundary/egress`): the pre-dial floor every route passes (kill switch, metadata /
 * link-local refusal), the TCP dial, the proxy tunnel (CONNECT or SOCKS5, always to the pinned IP) and the TLS wrap with
 * the mTLS client certificate. HTTP/1.1 (proxied or mTLS), HTTP/2 and WebSocket all ride the socket opened here; the
 * exchanges read over it live in `gateway-http1.ts` and `wire-body-reader.ts`.
 */
import { connect as netConnect, isIP } from 'node:net'
import type { Socket as NetSocket } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import type { ConnectionOptions as TlsConnectionOptions, TLSSocket } from 'node:tls'
import { parseStatusLine } from '../../core/http/field-syntax.ts'
import { ipRangeOf, stripBracketsAndZone } from '../../core/ports/floor-and-load.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type { GlobalKillSwitch } from '../../kill-switch.ts'
import { isMetadataOrLinkLocalAddress } from './gateway-address.ts'
import { bindEgressKillSwitchSignal, killSwitchAwareEgressError } from './gateway-headers.ts'
import { EgressDeniedError } from './gateway-types.ts'

// ---------------------------------------------------------------------------
// Egress route material
// ---------------------------------------------------------------------------

export class TransportConfigError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'TransportConfigError'
  }
}

export type EgressProxy = {
  /** Scheme of the proxy listener. `socks5h` is refused: it re-resolves the target name at the proxy (DNS rebind). */
  protocol: 'http:' | 'https:' | 'socks5:'
  host: string
  port: number
  /** Base64 `Proxy-Authorization` value for HTTP proxies. */
  authorization?: string
  username?: string
  password?: string
}

export type MtlsMaterial = {
  certPath: string
  keyPath: string
  caPath?: string
  cert: string
  key: string
  ca?: string
}

// ---------------------------------------------------------------------------
// Typed wire failures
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
  | 'h2_stream_closed_before_headers'
  /** The connection stood, and its TLS handshake failed: no byte of the request went out. */
  | 'tls_failed'
  /** The connection ended before the whole body came. */
  | 'body_cut'
  /** The body has a coding the gateway cannot undo. */
  | 'unreadable_body'
  /** The answer has a status outside 200 to 599, which a `Response` cannot hold. */
  | 'unusable_status'
/** The wire phase an abort interrupted: the TCP/TLS/proxy dial, the wait for response headers, or the body read. */
export type WirePhase = 'connect' | 'headers' | 'body'

const WIRE_FAILURE_KINDS: readonly WireFailureKind[] = [
  'connect_timeout',
  'headers_timeout',
  'body_timeout',
  'deadline_abort',
  'h2_unavailable',
  'h2_stream_closed_before_headers',
  'tls_failed',
  'body_cut',
  'unreadable_body',
  'unusable_status',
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

const LOST_ON_WIRE = 'lostOnWire'

/** Marks what a dial itself threw (non-enumerable, whatever the error's class). A built-in mistake is a bug of ours. */
function markLostOnWire(err: unknown): void {
  if (!(err instanceof Error) || !Object.isExtensible(err)) return
  if (err instanceof TypeError || err instanceof RangeError || err instanceof ReferenceError) return
  Object.defineProperty(err, LOST_ON_WIRE, { value: true, enumerable: false, configurable: true })
}

/** Whether the exchange failed inside its dial: a lost connection, TLS, or an answer cut short or that no parser reads. */
export const wasLostOnWire = (err: unknown): boolean => err instanceof Error && LOST_ON_WIRE in err

// ---------------------------------------------------------------------------
// Pre-dial floor
// ---------------------------------------------------------------------------

function assertDialableAddress(address: string): void {
  const pinnedIp = stripBracketsAndZone(address)
  if (pinnedIp && !isMetadataOrLinkLocalAddress(pinnedIp)) return
  throw new EgressDeniedError(
    'metadata_blocked',
    `Egress address "${address}" is a link-local/cloud-metadata endpoint; never permitted.`,
  )
}

/**
 * Run one dial under the floor every route shares: refused while the kill switch is tripped or when `address` is a
 * metadata / link-local endpoint, aborted when the switch trips mid-flight, and a trip wins over the error it caused.
 */
export async function withEgressFloor<T>(
  floor: {
    readonly ks: GlobalKillSwitch
    readonly tenantId: string | null
    readonly address: string
    readonly signal: AbortSignal | undefined
  },
  dial: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const { ks, tenantId } = floor
  ks.assertAllowed(tenantId)
  assertDialableAddress(floor.address)
  const bound = bindEgressKillSwitchSignal(ks, floor.signal, tenantId)
  try {
    return await dial(bound.signal)
  } catch (cause) {
    const err = killSwitchAwareEgressError(ks, tenantId, bound.signal, cause)
    // What an abort rejects with is its caller's reason, not a loss.
    if (!bound.signal.aborted) markLostOnWire(err)
    throw err
  } finally {
    bound.release()
  }
}

// ---------------------------------------------------------------------------
// Sockets, tunnels and TLS
// ---------------------------------------------------------------------------

/** What the next read of a `SocketReader` can expect of its socket. A failure stays: a cut stream is no clean end. */
type ReaderPhase =
  | { readonly kind: 'open' }
  | {
      readonly kind: 'waiting'
      readonly resolve: () => void
      readonly signal: AbortSignal
      readonly onAbort: () => void
    }
  | { readonly kind: 'ended' }
  | { readonly kind: 'failed'; readonly error: Error }
// Shared, so that a chunk or an end allocates no phase.
const OPEN: ReaderPhase = { kind: 'open' }
const ENDED: ReaderPhase = { kind: 'ended' }

/** Buffered reads of a proxy or upgrade handshake, then a clean hand-off of the socket to its next consumer. */
export class SocketReader {
  private buffer: Buffer<ArrayBufferLike> = Buffer.alloc(0)
  private phase: ReaderPhase = OPEN
  private readonly socket: NetSocket
  private readonly onData = (chunk: Buffer): void => {
    this.buffer = Buffer.concat([this.buffer, chunk])
    if (this.phase.kind === 'waiting') this.enter(OPEN)
  }
  private readonly onEnd = (): void => {
    if (this.phase.kind !== 'failed') this.enter(ENDED)
  }

  constructor(socket: NetSocket) {
    this.socket = socket
    socket.on('data', this.onData)
    socket.once('end', this.onEnd)
    socket.once('close', this.onEnd)
    socket.once('error', error => this.enter({ kind: 'failed', error }))
  }

  async readExactly(count: number, signal: AbortSignal): Promise<Buffer> {
    while (this.buffer.length < count) {
      await this.waitForMore(signal)
    }
    const out = this.buffer.subarray(0, count)
    this.buffer = this.buffer.subarray(count)
    return out
  }

  async readUntil(marker: string, maxBytes: number, signal: AbortSignal): Promise<string> {
    for (;;) {
      const idx = this.buffer.indexOf(marker)
      if (idx >= 0) {
        const out = this.buffer.subarray(0, idx + marker.length).toString('latin1')
        this.buffer = this.buffer.subarray(idx + marker.length)
        return out
      }
      if (this.buffer.length > maxBytes) throw new Error('proxy handshake response too large')
      await this.waitForMore(signal)
    }
  }

  /**
   * Hand the socket off to its next consumer: detach this reader's `data` listener (otherwise every
   * later chunk is concatenated into an orphaned buffer, O(n^2) for long sessions, and an `unshift`
   * of the leftover would be re-swallowed here) and reset flowing mode so the bytes reach whoever
   * attaches next. Returns the bytes read past the handshake.
   */
  takeBuffered(): Buffer<ArrayBufferLike> {
    this.socket.removeListener('data', this.onData)
    this.socket.readableFlowing = null
    const out = this.buffer
    this.buffer = Buffer.alloc(0)
    return out
  }

  /** Take the next phase, and wake the read that waited in the last one. */
  private enter(next: ReaderPhase): void {
    const last = this.phase
    this.phase = next
    if (last.kind !== 'waiting') return
    last.signal.removeEventListener('abort', last.onAbort)
    last.resolve()
  }

  /** Resolves on the next socket event; throws when the stream or the caller is already done. */
  private waitForMore(signal: AbortSignal): Promise<void> {
    if (signal.aborted) throw wireAbortReason(signal, 'connect')
    const phase = this.phase
    switch (phase.kind) {
      case 'failed':
        throw phase.error
      case 'ended':
        throw new Error('proxy closed the connection during handshake')
      case 'open':
      case 'waiting':
        return new Promise<void>((resolve, reject) => {
          const onAbort = () => {
            if (this.phase === waiting) this.phase = OPEN
            reject(wireAbortReason(signal, 'connect'))
          }
          const waiting: ReaderPhase = { kind: 'waiting', resolve, signal, onAbort }
          this.phase = waiting
          signal.addEventListener('abort', onAbort, { once: true })
        })
      default:
        return assertNever(phase)
    }
  }
}

export function connectTcp(host: string, port: number, signal: AbortSignal): Promise<NetSocket> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) return reject(wireAbortReason(signal, 'connect'))
    const socket = netConnect({ host, port })
    const onAbort = () => {
      socket.destroy()
      reject(wireAbortReason(signal, 'connect'))
    }
    signal.addEventListener('abort', onAbort, { once: true })
    socket.once('connect', () => {
      signal.removeEventListener('abort', onAbort)
      resolve(socket)
    })
    socket.once('error', err => {
      signal.removeEventListener('abort', onAbort)
      reject(err)
    })
  })
}

/** Run a proxy handshake on `socket`; on any failure (refusal, 407, abort) destroy it so no fd leaks. */
async function destroyOnHandshakeFailure<T>(
  socket: NetSocket,
  handshake: () => Promise<T>,
): Promise<T> {
  try {
    return await handshake()
  } catch (err) {
    socket.destroy()
    throw err
  }
}

export function socks5Tunnel(
  socket: NetSocket,
  target: { port: number; address: string },
  proxy: EgressProxy,
  signal: AbortSignal,
): Promise<NetSocket> {
  return destroyOnHandshakeFailure(socket, () => socks5Handshake(socket, target, proxy, signal))
}

async function socks5Handshake(
  socket: NetSocket,
  target: { port: number; address: string },
  proxy: EgressProxy,
  signal: AbortSignal,
): Promise<NetSocket> {
  const reader = new SocketReader(socket)
  const wantsAuth = Boolean(proxy.username || proxy.password)
  socket.write(Buffer.from([0x05, wantsAuth ? 0x02 : 0x01, 0x00, ...(wantsAuth ? [0x02] : [])]))
  const greeting = await reader.readExactly(2, signal)
  if (greeting[0] !== 0x05) throw new Error('SOCKS5 proxy returned an invalid version')
  const method = greeting[1]
  if (method === 0xff) throw new Error('SOCKS5 proxy rejected all authentication methods')
  if (method === 0x02) {
    const user = Buffer.from(proxy.username ?? '', 'utf8')
    const pass = Buffer.from(proxy.password ?? '', 'utf8')
    if (user.length > 255 || pass.length > 255) throw new Error('SOCKS5 credentials are too long')
    socket.write(
      Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]),
    )
    const auth = await reader.readExactly(2, signal)
    if (auth[0] !== 0x01 || auth[1] !== 0x00) throw new Error('SOCKS5 proxy authentication failed')
  } else if (method !== 0x00) {
    throw new Error(`SOCKS5 proxy selected unsupported auth method ${method}`)
  }

  // B5: always dial the gateway-pinned IP (never a name the proxy would re-resolve: no `socks5h` / ATYP 0x03).
  // IPv4 must be strict four-part decimal (`1..2.3` / `127.1` never coerce into a different address).
  const ip = ipRangeOf(target.address)
  if (!ip) {
    throw new Error(target.address.includes(':') ? 'invalid IPv6 address' : 'invalid IPv4 address')
  }
  const addressBytes = Buffer.from(ip.bytes)
  const atyp = ip.kind === 'ipv6' ? 0x04 : 0x01
  const portBytes = Buffer.alloc(2)
  portBytes.writeUInt16BE(target.port)
  socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, atyp]), addressBytes, portBytes]))
  const head = await reader.readExactly(4, signal)
  if (head[0] !== 0x05) throw new Error('SOCKS5 proxy returned an invalid connect reply')
  if (head[1] !== 0x00) throw new Error(`SOCKS5 proxy rejected CONNECT (reply ${head[1]})`)
  const boundAtyp = head[3]
  const boundLen =
    boundAtyp === 0x01
      ? 4
      : boundAtyp === 0x04
        ? 16
        : (await reader.readExactly(1, signal)).readUInt8(0)
  await reader.readExactly(boundLen + 2, signal)
  const buffered = reader.takeBuffered()
  if (buffered.length > 0) socket.unshift(buffered)
  return socket
}

export function httpProxyTunnel(
  socket: NetSocket,
  target: { address: string; port: number },
  proxy: EgressProxy,
  signal: AbortSignal,
): Promise<NetSocket> {
  return destroyOnHandshakeFailure(socket, () =>
    httpConnectHandshake(socket, target, proxy, signal),
  )
}

async function httpConnectHandshake(
  socket: NetSocket,
  target: { address: string; port: number },
  proxy: EgressProxy,
  signal: AbortSignal,
): Promise<NetSocket> {
  const reader = new SocketReader(socket)
  // B5: CONNECT to the gateway-pinned IP so the proxy cannot re-resolve (DNS-rebind) the name; the hostname stays
  // on TLS SNI / the inner `Host` header only.
  const authority = `${connectAuthorityHost(target.address)}:${target.port}`
  const lines = [
    `CONNECT ${authority} HTTP/1.1`,
    `Host: ${authority}`,
    'Proxy-Connection: keep-alive',
    ...(proxy.authorization ? [`Proxy-Authorization: ${proxy.authorization}`] : []),
    '',
    '',
  ]
  socket.write(lines.join('\r\n'))
  const head = await reader.readUntil('\r\n\r\n', 16 * 1024, signal)
  const status = parseStatusLine(head.split('\r\n')[0] ?? '')
  if (status === null) throw new Error('HTTP proxy returned a malformed CONNECT response')
  if (status < 200 || status > 299) throw new Error(`HTTP proxy refused CONNECT (status ${status})`)
  const buffered = reader.takeBuffered()
  if (buffered.length > 0) socket.unshift(buffered)
  return socket
}

/** Pinned IP literal for a CONNECT authority (IPv6 bracketed, zone id stripped). */
function connectAuthorityHost(address: string): string {
  const ip = ipRangeOf(address)
  if (!ip) throw new Error('CONNECT target must be a pinned IP address')
  const bare = stripBracketsAndZone(address)
  return ip.kind === 'ipv6' ? `[${bare}]` : bare
}

/**
 * TLS over an open `socket` to `hostname` (bracketed or bare). SNI only names a DNS host (an IP-literal servername is
 * rejected by node:tls); `host` pins the identity the certificate is checked against, so a tunnelled IP-literal peer is
 * never verified as the tunnel's own endpoint.
 */
function tlsOptions(
  hostname: string,
  socket: NetSocket,
  rejectUnauthorized: boolean,
  mtls: MtlsMaterial | null,
): TlsConnectionOptions {
  const bare = stripBracketsAndZone(hostname)
  return {
    socket,
    host: bare,
    ...(isIP(bare) === 0 ? { servername: bare } : {}),
    rejectUnauthorized,
    ...(mtls ? { cert: mtls.cert, key: mtls.key, ...(mtls.ca ? { ca: mtls.ca } : {}) } : {}),
  }
}

/** CONNECT (http: / https: proxy) or SOCKS5 tunnel to the PINNED IP: the proxy never re-resolves the target name. */
async function openProxyTunnel(
  proxy: EgressProxy,
  target: { address: string; port: number },
  rejectUnauthorized: boolean,
  signal: AbortSignal,
): Promise<NetSocket> {
  const raw = await connectTcp(proxy.host, proxy.port, signal)
  if (proxy.protocol === 'socks5:') return socks5Tunnel(raw, target, proxy, signal)
  if (proxy.protocol === 'http:') return httpProxyTunnel(raw, target, proxy, signal)
  // The proxy hop itself is TLS, so Proxy-Authorization never crosses the wire in cleartext. A failed handshake (or a
  // synchronous tls.connect throw) releases the raw TCP socket too.
  return destroyOnHandshakeFailure(raw, async () => {
    const proxyTls = tlsConnect(tlsOptions(proxy.host, raw, rejectUnauthorized, null))
    await waitForTls(proxyTls, signal)
    return httpProxyTunnel(proxyTls, target, proxy, signal)
  })
}

/** How one wire is routed and secured. Every field is explicit: a forgotten proxy or certificate is a silent bypass. */
export interface WireStreamRoute {
  readonly rejectUnauthorized: boolean
  readonly proxy: EgressProxy | null
  readonly mtls: MtlsMaterial | null
  /** Protocols to offer over TLS; the caller checks `alpnProtocol` on the stream it gets. */
  readonly alpn: readonly string[] | null
}

/**
 * Open the byte stream for `url`: through `route.proxy` when one is configured (any scheme: the bytes ride an opaque
 * tunnel), else straight to the pinned `address`; an `https:` URL is wrapped in TLS presenting the `route.mtls` certificate.
 */
export async function openPinnedWireStream(
  url: URL,
  address: { readonly address: string },
  signal: AbortSignal,
  route: WireStreamRoute,
): Promise<NetSocket | TLSSocket> {
  assertDialableAddress(address.address)
  const isHttps = url.protocol === 'https:'
  const target = {
    address: address.address,
    port: url.port ? Number(url.port) : isHttps ? 443 : 80,
  }
  const base = route.proxy
    ? await openProxyTunnel(route.proxy, target, route.rejectUnauthorized, signal)
    : await connectTcp(target.address, target.port, signal)
  if (!isHttps) return base
  return destroyOnHandshakeFailure(base, async () => {
    const tlsSocket = tlsConnect({
      ...tlsOptions(url.hostname, base, route.rejectUnauthorized, route.mtls),
      ...(route.alpn ? { ALPNProtocols: [...route.alpn] } : {}),
    })
    await waitForTls(tlsSocket, signal)
    return tlsSocket
  })
}

function waitForTls(socket: TLSSocket, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      socket.destroy()
      reject(wireAbortReason(signal, 'connect'))
    }
    if (signal.aborted) return onAbort()
    signal.addEventListener('abort', onAbort, { once: true })
    socket.once('secureConnect', () => {
      signal.removeEventListener('abort', onAbort)
      resolve()
    })
    socket.once('error', err => {
      signal.removeEventListener('abort', onAbort)
      reject(err)
    })
  })
}
