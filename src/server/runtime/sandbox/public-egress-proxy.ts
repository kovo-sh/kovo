/**
 * Shared public-IP DNS-pinning HTTP egress proxy for sandboxed builds (`LabBuildExecutor`, `remediation/repo-exec`).
 *
 * Speaks the HTTP/1.1 forward-proxy protocol on a host Unix socket (bind-mounted into a `--network none` container)
 * and/or over individual duplex streams handed in by a stdio-mux `OPEN_EGRESS` channel ({@link PublicEgressProxy.acceptStream}).
 *
 * Admission (identical for `CONNECT host:port` tunnels and absolute-URI `http://host/...` requests):
 *  - only ports 80 and 443 (absolute-URI requests: `http:` on port 80 only);
 *  - DNS is resolved ONCE on the host and EVERY answer must classify as public through the shared egress-gateway
 *    classifier (loopback, link-local/IMDS, RFC1918, CGNAT, ULA, IPv4-mapped IPv6 and reserved ranges are refused;
 *    one non-public answer refuses the whole host, defeating mixed public+private DNS);
 *  - no answer may equal an address bound to a local network interface (public-IP host hairpin);
 *  - the validated address is pinned for the dial — the client's hostname is never re-resolved.
 *
 * Every tunnel/request outcome emits exactly one `lab.build.egress_allowed` or `lab.build.egress_denied` event.
 */
import { chmodSync } from 'node:fs'
import {
  createServer,
  STATUS_CODES,
  request as httpRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type Server,
  type ServerResponse,
} from 'node:http'
import { connect, isIP, type Socket } from 'node:net'
import { networkInterfaces } from 'node:os'
import type { Duplex } from 'node:stream'
import ipaddr from 'ipaddr.js'
import { assertNever } from '../../../shared/run-status.ts'
import {
  defaultResolveHost,
  isPublicIpAddress,
  stripBracketsAndZone,
} from '../../boundary/egress/gateway-address.ts'
import { EgressDeniedError } from '../../boundary/egress/gateway-types.ts'
import { RunScope } from '../../core/fx/run-scope.ts'
import { CONNECTION_SPECIFIC, connectionNominated } from '../../core/http/hop-by-hop.ts'
import { listenDisposable } from '../disposable-handles.ts'

/** Web ports a sandboxed build may reach; protocol policy, not a resource ceiling. */
const WEB_EGRESS_PORTS: ReadonlySet<number> = new Set([80, 443])
const PLAIN_HTTP_PORT = 80

export type PublicEgressMode = 'connect' | 'absolute_http' | 'upgrade' | 'protocol'

export type PublicEgressDenyReason =
  | 'malformed_request'
  | 'origin_form_request'
  | 'scheme_not_http'
  | 'port_not_allowed'
  | 'host_not_allowlisted'
  | 'dns_empty'
  | 'dns_failed'
  | 'non_public_address'
  | 'local_interface_address'
  | 'upgrade_refused'
  | 'upstream_unreachable'
  | 'proxy_closed'
  | 'proxy_error'

export type PublicEgressEvent =
  | {
      readonly counter: 'lab.build.egress_allowed'
      readonly mode: 'connect' | 'absolute_http'
      readonly host: string
      readonly port: number
      readonly pinnedAddress: string
    }
  | {
      readonly counter: 'lab.build.egress_denied'
      readonly mode: PublicEgressMode
      readonly target: string
      readonly reason: PublicEgressDenyReason
      readonly detail: string
    }

/** Where the proxy accepts clients: a host Unix socket (plus streams), or only mux-delivered streams. */
export type PublicEgressListen =
  | { readonly kind: 'unix_socket'; readonly socketPath: string }
  | { readonly kind: 'streams_only' }

/** Which public hostnames may be reached (IP checks apply in both cases). */
export type PublicEgressHostPolicy =
  | { readonly kind: 'any_public' }
  | { readonly kind: 'allowlist'; readonly hosts: readonly string[] }

/** Host DNS / dial / NIC enumeration, or injected fakes (loopback dialer + scripted resolver in tests). */
export type PublicEgressNetwork =
  | { readonly kind: 'host' }
  | {
      readonly kind: 'injected'
      readonly resolveHost: (hostname: string) => Promise<string[]>
      readonly dial: (address: string, port: number) => Socket
      readonly localAddresses: () => readonly string[]
    }

export interface PublicEgressProxyOptions {
  readonly listen: PublicEgressListen
  readonly hostPolicy: PublicEgressHostPolicy
  readonly network: PublicEgressNetwork
  /** Telemetry sink: one event per tunnel/request outcome. */
  readonly onEgress: (event: PublicEgressEvent) => void
}

export interface PublicEgressProxy {
  /** Serve one client stream (e.g. a stdio-mux `OPEN_EGRESS` channel) with the same proxy protocol + policy. */
  acceptStream(stream: Duplex): void
  /** Idempotent: destroys every client/upstream stream and closes the listener. */
  close(): Promise<void>
}

type Admission =
  | { readonly ok: true; readonly host: string; readonly port: number; readonly address: string }
  | {
      readonly ok: false
      readonly reason: PublicEgressDenyReason
      readonly detail: string
      readonly status: number
    }

interface NetworkOps {
  resolveHost(hostname: string): Promise<string[]>
  dial(address: string, port: number): Socket
  localAddresses(): readonly string[]
}

function hostLocalAddresses(): string[] {
  return Object.values(networkInterfaces()).flatMap(list => (list ?? []).map(nic => nic.address))
}

function networkOps(network: PublicEgressNetwork): NetworkOps {
  switch (network.kind) {
    case 'host':
      return {
        resolveHost: defaultResolveHost,
        dial: (address, port) => connect({ host: address, port }),
        localAddresses: hostLocalAddresses,
      }
    case 'injected':
      return network
    default:
      return assertNever(network, 'Unhandled public egress network kind')
  }
}

function hostAllowed(policy: PublicEgressHostPolicy): (host: string) => boolean {
  switch (policy.kind) {
    case 'any_public':
      return () => true
    case 'allowlist': {
      const hosts = new Set(policy.hosts.map(normalizeHost))
      return host => hosts.has(host)
    }
    default:
      return assertNever(policy, 'Unhandled public egress host policy')
  }
}

function normalizeHost(host: string): string {
  return stripBracketsAndZone(host).toLowerCase().replace(/\.$/, '')
}

/** Canonical text form (IPv4-mapped IPv6 unmapped, IPv6 compressed) or `null` for a non-IP string. */
function canonicalAddress(address: string): string | null {
  const bare = stripBracketsAndZone(address)
  return ipaddr.isValid(bare) ? ipaddr.process(bare).toString().toLowerCase() : null
}

/** `host:port` / `[v6]:port` authority of a CONNECT request line. */
function parseAuthority(target: string): { host: string; port: number } | null {
  const match = /^\[([^\]]+)\]:(\d{1,5})$/.exec(target) ?? /^([^:[\]]+):(\d{1,5})$/.exec(target)
  if (!match) return null
  const host = normalizeHost(match[1]!)
  return host ? { host, port: Number(match[2]) } : null
}

/** RFC 9110 §7.6.1: drop connection-specific headers and any header the `Connection` field nominates. */
function endToEndHeaders(headers: IncomingHttpHeaders): OutgoingHttpHeaders {
  const nominated = connectionNominated(headers)
  return Object.fromEntries(
    Object.entries(headers).filter(
      ([name, value]) =>
        value !== undefined && !CONNECTION_SPECIFIC.has(name) && !nominated.has(name),
    ),
  )
}

function refuse(stream: Duplex, status: number): void {
  const line = `HTTP/1.1 ${status} ${STATUS_CODES[status] ?? ''}`
  stream.end(`${line}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
}

export async function startPublicEgressProxy(
  options: PublicEgressProxyOptions,
): Promise<PublicEgressProxy> {
  const ops = networkOps(options.network)
  const isHostAllowed = hostAllowed(options.hostPolicy)
  const streams = new Set<Duplex>()
  let closed = false

  const track = (stream: Duplex): void => {
    streams.add(stream)
    stream.once('close', () => streams.delete(stream))
  }
  const denied = (
    mode: PublicEgressMode,
    target: string,
    reason: PublicEgressDenyReason,
    detail: string,
  ): void => options.onEgress({ counter: 'lab.build.egress_denied', mode, target, reason, detail })

  const admit = async (rawHost: string, port: number): Promise<Admission> => {
    const host = normalizeHost(rawHost)
    if (!WEB_EGRESS_PORTS.has(port))
      return { ok: false, reason: 'port_not_allowed', detail: `port ${port}`, status: 403 }
    if (!isHostAllowed(host))
      return { ok: false, reason: 'host_not_allowlisted', detail: host, status: 403 }
    let addresses: string[]
    try {
      addresses = isIP(host) ? [host] : await ops.resolveHost(host)
    } catch (err) {
      if (!(err instanceof EgressDeniedError && err.code === 'dns_failed')) throw err
      return { ok: false, reason: err.code, detail: err.message, status: 502 }
    }
    if (closed)
      return { ok: false, reason: 'proxy_closed', detail: 'closed during DNS', status: 503 }
    if (addresses.length === 0) return { ok: false, reason: 'dns_empty', detail: host, status: 502 }
    const nonPublic = addresses.find(address => !isPublicIpAddress(address))
    if (nonPublic !== undefined)
      return { ok: false, reason: 'non_public_address', detail: nonPublic, status: 403 }
    const local = new Set(ops.localAddresses().map(canonicalAddress))
    const hairpin = addresses.find(address => local.has(canonicalAddress(address)))
    if (hairpin !== undefined)
      return { ok: false, reason: 'local_interface_address', detail: hairpin, status: 403 }
    return { ok: true, host, port, address: canonicalAddress(addresses[0]!) ?? addresses[0]! }
  }

  const onConnect = async (req: IncomingMessage, client: Duplex, head: Buffer): Promise<void> => {
    track(client)
    client.on('error', () => client.destroy())
    const target = req.url ?? ''
    const authority = parseAuthority(target)
    if (!authority) {
      denied('connect', target, 'malformed_request', 'CONNECT target is not host:port')
      return refuse(client, 400)
    }
    const admission = await admit(authority.host, authority.port)
    if (!admission.ok) {
      denied('connect', target, admission.reason, admission.detail)
      return refuse(client, admission.status)
    }
    const upstream = ops.dial(admission.address, admission.port)
    track(upstream)
    let established = false
    upstream.once('error', err => {
      if (!established) {
        denied('connect', target, 'upstream_unreachable', err.message)
        refuse(client, 502)
      } else client.destroy()
    })
    upstream.once('connect', () => {
      established = true
      options.onEgress({
        counter: 'lab.build.egress_allowed',
        mode: 'connect',
        host: admission.host,
        port: admission.port,
        pinnedAddress: admission.address,
      })
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      upstream.pipe(client)
      client.pipe(upstream)
      client.once('close', () => upstream.destroy())
      upstream.once('close', () => client.destroy())
    })
  }

  const onRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const target = req.url ?? ''
    const deny = (reason: PublicEgressDenyReason, detail: string, status: number): void => {
      denied('absolute_http', target, reason, detail)
      res.writeHead(status, { Connection: 'close', 'Content-Length': 0 }).end()
    }
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(target))
      return deny('origin_form_request', 'proxy requires absolute-form request target', 400)
    let url: URL
    try {
      url = new URL(target)
    } catch (err) {
      return deny('malformed_request', err instanceof Error ? err.message : String(err), 400)
    }
    if (url.protocol !== 'http:') return deny('scheme_not_http', url.protocol, 403)
    const port = url.port === '' ? PLAIN_HTTP_PORT : Number(url.port)
    if (port !== PLAIN_HTTP_PORT) return deny('port_not_allowed', `port ${port}`, 403)
    const admission = await admit(url.hostname, port)
    if (!admission.ok) return deny(admission.reason, admission.detail, admission.status)
    const headers = endToEndHeaders(req.headers)
    headers.host = url.host
    headers.connection = 'close'
    const upstreamReq = httpRequest({
      method: req.method,
      path: `${url.pathname}${url.search}`,
      headers,
      setHost: false,
      createConnection: () => {
        const socket = ops.dial(admission.address, admission.port)
        track(socket)
        socket.once('connect', () =>
          options.onEgress({
            counter: 'lab.build.egress_allowed',
            mode: 'absolute_http',
            host: admission.host,
            port: admission.port,
            pinnedAddress: admission.address,
          }),
        )
        return socket
      },
    })
    upstreamReq.once('error', err => {
      if (res.headersSent) return res.destroy(err)
      deny('upstream_unreachable', err.message, 502)
    })
    upstreamReq.once('response', upstreamRes => {
      res.writeHead(upstreamRes.statusCode ?? 502, endToEndHeaders(upstreamRes.headers))
      upstreamRes.pipe(res)
    })
    req.pipe(upstreamReq)
  }

  const server: Server = createServer((req, res) => {
    onRequest(req, res).catch((err: unknown) => {
      denied('absolute_http', req.url ?? '', 'proxy_error', String(err))
      if (res.headersSent) res.destroy()
      else res.writeHead(502, { Connection: 'close', 'Content-Length': 0 }).end()
    })
  })
  server.keepAliveTimeout = 0
  server.on('connect', (req: IncomingMessage, client: Duplex, head: Buffer) => {
    onConnect(req, client, head).catch((err: unknown) => {
      denied('connect', req.url ?? '', 'proxy_error', String(err))
      refuse(client, 502)
    })
  })
  server.on('upgrade', (req: IncomingMessage, client: Duplex) => {
    denied('upgrade', req.url ?? '', 'upgrade_refused', String(req.headers.upgrade ?? ''))
    refuse(client, 403)
  })
  server.on('clientError', (err: NodeJS.ErrnoException, client: Duplex) => {
    if (err.code === 'ECONNRESET') return void client.destroy()
    denied('protocol', '', 'malformed_request', err.message)
    if (client.writable) refuse(client, 400)
    else client.destroy()
  })

  const scope = new RunScope()
  switch (options.listen.kind) {
    case 'unix_socket':
      await listenDisposable(scope, server, { socketPath: options.listen.socketPath })
      // The container's non-root uid must be able to connect to the bind-mounted socket.
      chmodSync(options.listen.socketPath, 0o666)
      break
    case 'streams_only':
      break
    default:
      assertNever(options.listen, 'Unhandled public egress listen kind')
  }

  return {
    acceptStream: (stream: Duplex) => {
      if (closed) {
        stream.destroy()
        return
      }
      track(stream)
      server.emit('connection', stream)
    },
    close: async () => {
      closed = true
      for (const stream of streams) stream.destroy()
      streams.clear()
      server.closeAllConnections()
      await scope.dispose()
    },
  }
}
