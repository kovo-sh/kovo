/**
 * `kovo.repoExec` Phase-1 egress choke point: a host-side HTTP CONNECT proxy that tunnels ONLY to the exact
 * allowlisted public-registry hostnames on port 443, resolving DNS once on the host and dialing the pinned address
 * only when EVERY resolved address classifies as public (RFC1918, loopback, link-local, metadata, CGNAT, ULA and
 * reserved ranges are refused through the shared egress-gateway classifier). Plain-HTTP proxying is refused.
 *
 * The proxy listens on a host Unix socket that is bind-mounted (read-only) into the `--network none` Phase-1
 * container; an in-container loopback relay forwards to it, so this proxy is the container's only way out.
 */
import { chmodSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server } from 'node:http'
import { connect, type Socket } from 'node:net'
import type { Duplex } from 'node:stream'
import { defaultResolveHost, isPublicIpAddress } from '../boundary/egress/gateway-address.ts'

export interface RegistryEgressProxy {
  /** Denied CONNECT/HTTP attempts so far (`host:port` + reason), surfaced in Tier-3 results. */
  readonly denials: readonly string[]
  close(): Promise<void>
}

export interface RegistryEgressProxyOptions {
  /** Unix socket path to listen on (made connectable by the container's non-root uid). */
  readonly socketPath: string
  readonly allowedHosts: readonly string[]
  readonly resolveHost?: (hostname: string) => Promise<string[]>
  /** Upstream dialer (tests inject a loopback dialer; production dials the pinned public address on :443). */
  readonly dial?: (address: string, port: number) => Socket
}

function refuse(socket: Duplex, status: string): void {
  socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`)
}

function parseConnectTarget(target: string | undefined): { host: string; port: number } | null {
  if (!target) return null
  const colon = target.lastIndexOf(':')
  if (colon <= 0) return null
  const host = target.slice(0, colon).toLowerCase()
  const port = Number(target.slice(colon + 1))
  if (!Number.isInteger(port) || host.startsWith('[')) return null
  return { host, port }
}

export async function startRegistryEgressProxy(
  options: RegistryEgressProxyOptions,
): Promise<RegistryEgressProxy> {
  const allowed = new Set(options.allowedHosts.map(h => h.toLowerCase()))
  const resolveHost = options.resolveHost ?? defaultResolveHost
  const dial = options.dial ?? ((address: string, port: number) => connect({ host: address, port }))
  const denials: string[] = []
  const sockets = new Set<Duplex>()
  let closed = false

  const deny = (socket: Duplex, target: string, reason: string, status = '403 Forbidden'): void => {
    denials.push(`${target}: ${reason}`)
    refuse(socket, status)
  }

  const onConnect = async (req: IncomingMessage, client: Duplex, head: Buffer): Promise<void> => {
    sockets.add(client)
    client.on('close', () => sockets.delete(client))
    client.on('error', () => client.destroy())
    const target = parseConnectTarget(req.url)
    const label = req.url ?? '(empty)'
    if (!target) return deny(client, label, 'malformed CONNECT target', '400 Bad Request')
    if (target.port !== 443) return deny(client, label, 'port not 443')
    if (!allowed.has(target.host))
      return deny(client, label, 'host not on public-registry allowlist')
    const addresses = await resolveHost(target.host)
    // close() may have run during DNS resolution: never dial upstream for an already-torn-down proxy.
    if (closed) {
      client.destroy()
      return
    }
    if (addresses.length === 0)
      return deny(client, label, 'DNS returned no addresses', '502 Bad Gateway')
    const nonPublic = addresses.find(address => !isPublicIpAddress(address))
    if (nonPublic) return deny(client, label, `resolved to non-public address ${nonPublic}`)
    const upstream = dial(addresses[0]!, target.port)
    sockets.add(upstream)
    upstream.on('close', () => sockets.delete(upstream))
    upstream.once('error', err => {
      denials.push(`${label}: upstream error ${err.message}`)
      client.destroy()
    })
    upstream.once('connect', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      upstream.pipe(client)
      client.pipe(upstream)
    })
  }

  const server: Server = createServer((req, res) => {
    denials.push(`${req.method ?? '?'} ${req.url ?? ''}: plain-HTTP proxying refused`)
    res.writeHead(403, { Connection: 'close' }).end()
  })
  server.on('connection', (socket: Socket) => {
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
  })
  server.on('connect', (req: IncomingMessage, client: Duplex, head: Buffer) => {
    onConnect(req, client, head).catch((err: unknown) => {
      deny(
        client,
        req.url ?? '(empty)',
        `proxy error ${err instanceof Error ? err.message : String(err)}`,
        '502 Bad Gateway',
      )
    })
  })

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject)
    server.listen(options.socketPath, () => {
      server.off('error', reject)
      resolve()
    })
  })
  chmodSync(options.socketPath, 0o666)
  return {
    denials,
    close: async () => {
      closed = true
      for (const socket of sockets) socket.destroy()
      server.closeAllConnections()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}
