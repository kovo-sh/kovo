/**
 * Layer-1 egress parity (<5s, loopback only): every broker WebSocket dial rides the configured
 * `KOVO_EGRESS_PROXY` tunnel (HTTP CONNECT or SOCKS5, always to the pinned IP), a refused tunnel fails
 * closed instead of dialing the target directly, and a configured mTLS client certificate is presented on
 * both `wss:` upgrades and HTTP/1.1 requests (never the cert-less fallback wire).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { createServer as createHttpServer, type IncomingMessage, type Server } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import {
  connect as netConnect,
  createServer as createTcpServer,
  type AddressInfo,
  type Socket,
} from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { Duplex } from 'node:stream'
import type { TLSSocket } from 'node:tls'
import { after, test } from 'node:test'
import { defaultWsTransport } from '../src/server/boundary/transport/broker-ws.ts'
import {
  type Grant,
  type PublicAddress,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type {
  EgressProxy,
  MtlsMaterial,
} from '../src/server/boundary/transport/transport-config.ts'
import { createHttpTransport } from '../src/server/boundary/transport/transport.ts'
import { runGraphqlWsExchange } from '../src/server/boundary/transport/ws-broker.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'

const LOOPBACK: PublicAddress = { address: '127.0.0.1', family: 4 }
const DIRECT = { proxy: null, mtls: null } as const
const CLIENT_CN = 'kovo-mtls-canary'

const closers: Array<() => Promise<void>> = []
after(async () => {
  for (const close of closers.splice(0).reverse()) await close()
})

/** Track every accepted socket so teardown never waits on a live keep-alive/upgraded connection. */
function track<T extends Server | ReturnType<typeof createTcpServer>>(server: T): T {
  const sockets = new Set<Socket>()
  server.on('connection', (socket: Socket) => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
  })
  closers.push(async () => {
    if ('closeAllConnections' in server) server.closeAllConnections()
    for (const socket of sockets) socket.destroy()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })
  return server
}

async function listen(server: Server | ReturnType<typeof createTcpServer>): Promise<number> {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return (server.address() as AddressInfo).port
}

function serverFrame(text: string): Buffer {
  const payload = Buffer.from(text)
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}

/** Unmask the first client text frame of a chunk (test frames are < 126 bytes). */
function clientText(chunk: Buffer): string | null {
  if (chunk.length < 6 || (chunk[0]! & 0x0f) !== 0x1) return null
  const len = chunk[1]! & 0x7f
  const mask = chunk.subarray(2, 6)
  const out = Buffer.alloc(len)
  for (let i = 0; i < len; i += 1) out[i] = chunk[6 + i]! ^ mask[i % 4]!
  return out.toString('utf8')
}

type Upgrade = { remotePort: number; host: string; peerCn: string | null }

/** WebSocket endpoint that echoes text frames (or answers graphql-ws) and records who dialed it. */
function attachWs(server: Server, upgrades: Upgrade[]): void {
  server.on('upgrade', (req: IncomingMessage, socket: Duplex) => {
    const raw = socket as Socket
    const tls = socket as TLSSocket
    const peer = typeof tls.getPeerCertificate === 'function' ? tls.getPeerCertificate() : null
    upgrades.push({
      remotePort: raw.remotePort ?? -1,
      host: req.headers.host ?? '',
      peerCn: peer && typeof peer.subject?.CN === 'string' ? peer.subject.CN : null,
    })
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key'] ?? ''}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    const protocol = req.headers['sec-websocket-protocol']
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n${protocol ? `Sec-WebSocket-Protocol: ${protocol}\r\n` : ''}\r\n`,
    )
    socket.on('error', () => {})
    socket.on('data', (chunk: Buffer) => {
      const text = clientText(chunk)
      if (text === null) return
      const type = (() => {
        try {
          return (JSON.parse(text) as { type?: string }).type ?? null
        } catch {
          return null
        }
      })()
      if (type === 'connection_init') socket.write(serverFrame('{"type":"connection_ack"}'))
      else if (type === 'subscribe') {
        socket.write(serverFrame('{"type":"next","id":"1","payload":{"data":{"n":1}}}'))
        socket.write(serverFrame('{"type":"complete","id":"1"}'))
      } else socket.write(serverFrame(`echo:${text}`))
    })
  })
}

/** HTTP CONNECT proxy: records each CONNECT authority and the local port of its upstream socket. */
async function startConnectProxy(opts: { refuse?: boolean } = {}) {
  const connects: string[] = []
  const upstreamPorts: number[] = []
  const server = createTcpServer(client => {
    client.on('error', () => {})
    client.once('data', (head: Buffer) => {
      const authority = /^CONNECT (\S+) HTTP\/1\.1\r\n/.exec(head.toString('latin1'))?.[1] ?? ''
      connects.push(authority)
      if (opts.refuse) {
        client.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
        return
      }
      const [host, port] = [
        authority.slice(0, authority.lastIndexOf(':')),
        authority.slice(authority.lastIndexOf(':') + 1),
      ]
      const upstream = netConnect({ host, port: Number(port) }, () => {
        upstreamPorts.push(upstream.localPort ?? -1)
        client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        client.pipe(upstream).pipe(client)
      })
      upstream.on('error', () => client.destroy())
      client.on('close', () => upstream.destroy())
    })
  })
  track(server)
  const port = await listen(server)
  const proxy: EgressProxy = { protocol: 'http:', host: '127.0.0.1', port }
  return { proxy, connects, upstreamPorts }
}

/** Minimal no-auth SOCKS5 proxy (IPv4 CONNECT only): records each target and its upstream local port. */
async function startSocks5Proxy() {
  const targets: string[] = []
  const upstreamPorts: number[] = []
  const server = createTcpServer(client => {
    client.on('error', () => {})
    client.once('data', () => {
      client.write(Buffer.from([0x05, 0x00]))
      client.once('data', (req: Buffer) => {
        const host = [...req.subarray(4, 8)].join('.')
        const port = req.readUInt16BE(8)
        targets.push(`${host}:${port}`)
        const upstream = netConnect({ host, port }, () => {
          upstreamPorts.push(upstream.localPort ?? -1)
          client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
          client.pipe(upstream).pipe(client)
        })
        upstream.on('error', () => client.destroy())
        client.on('close', () => upstream.destroy())
      })
    })
  })
  track(server)
  const port = await listen(server)
  const proxy: EgressProxy = { protocol: 'socks5:', host: '127.0.0.1', port }
  return { proxy, targets, upstreamPorts }
}

const wireOptions = (
  egress: { proxy: EgressProxy | null; mtls: MtlsMaterial | null },
  sendMessages: string[] = [],
) => ({
  headers: {},
  sendMessages,
  maxFrames: 10,
  maxBytes: 64 * 1024,
  timeoutMs: 2_000,
  rejectUnauthorized: false,
  egress,
  live: recordingWsLiveHooks().live,
  logicalHost: null,
})

let material: MtlsMaterial | undefined
/** Throwaway self-signed client/server certificate (CN `kovo-mtls-canary`), generated per test process. */
function mtlsMaterial(): MtlsMaterial {
  if (material) return material
  const dir = mkdtempSync(join(tmpdir(), 'kovo-mtls-'))
  const certPath = join(dir, 'cert.pem')
  const keyPath = join(dir, 'key.pem')
  const gen = spawnSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      `/CN=${CLIENT_CN}`,
      '-keyout',
      keyPath,
      '-out',
      certPath,
    ],
    { stdio: 'pipe', timeout: 5_000 },
  )
  assert.equal(
    gen.status,
    0,
    `openssl must generate the mTLS fixture: ${gen.stderr?.toString() ?? gen.error}`,
  )
  material = {
    certPath,
    keyPath,
    cert: readFileSync(certPath, 'utf8'),
    key: readFileSync(keyPath, 'utf8'),
  }
  rmSync(dir, { recursive: true, force: true })
  return material
}

test('ws one-shot dial tunnels through the HTTP CONNECT proxy to the pinned IP, never direct', async () => {
  const upgrades: Upgrade[] = []
  const server = createHttpServer()
  track(server)
  attachWs(server, upgrades)
  const port = await listen(server)
  const { proxy, connects, upstreamPorts } = await startConnectProxy()

  const out = await defaultWsTransport(
    new URL(`http://app.egress.test:${port}/ws`),
    LOOPBACK,
    AbortSignal.timeout(4_000),
    wireOptions({ proxy, mtls: null }, ['ping-canary']),
  )
  assert.equal(out.connected, true)
  assert.equal(out.error, null)
  assert.deepEqual(
    out.frames.map(f => `${f.direction}:${f.rawBytes.toString('utf8')}`),
    ['sent:ping-canary', 'received:echo:ping-canary'],
  )
  // The proxy was asked for the PINNED IP (it never re-resolves the name); the name rides only the Host header.
  assert.deepEqual(connects, [`127.0.0.1:${port}`])
  assert.equal(upgrades.length, 1)
  assert.equal(upgrades[0]!.host, `app.egress.test:${port}`)
  assert.deepEqual(
    upgrades.map(u => u.remotePort),
    upstreamPorts,
    'the only upgrade came from the proxy upstream',
  )
})

test('graphql-ws conversation dials through a SOCKS5 proxy', async () => {
  const upgrades: Upgrade[] = []
  const server = createHttpServer()
  track(server)
  attachWs(server, upgrades)
  const port = await listen(server)
  const { proxy, targets, upstreamPorts } = await startSocks5Proxy()

  const out = await runGraphqlWsExchange(
    new URL(`http://app.egress.test:${port}/graphql`),
    LOOPBACK,
    wireOptions({ proxy, mtls: null }),
    { dialect: 'graphql-ws', query: 'subscription { n }' },
    AbortSignal.timeout(4_000),
  )
  assert.deepEqual(out.graphqlWs?.end, { kind: 'server_complete' })
  assert.equal(out.graphqlWs?.nextCount, 1)
  assert.deepEqual(targets, [`127.0.0.1:${port}`])
  assert.deepEqual(
    upgrades.map(u => u.remotePort),
    upstreamPorts,
  )
})

test('a refused proxy tunnel fails closed: no direct fallback dial to the target', async () => {
  const upgrades: Upgrade[] = []
  const server = createHttpServer()
  track(server)
  attachWs(server, upgrades)
  const port = await listen(server)
  const { proxy, connects } = await startConnectProxy({ refuse: true })

  const out = await defaultWsTransport(
    new URL(`http://app.egress.test:${port}/ws`),
    LOOPBACK,
    AbortSignal.timeout(4_000),
    wireOptions({ proxy, mtls: null }, ['never-sent']),
  )
  assert.equal(out.connected, false)
  assert.match(out.error ?? '', /refused CONNECT \(status 403\)/)
  assert.deepEqual(out.frames, [])
  assert.equal(connects.length, 1)
  assert.equal(upgrades.length, 0, 'the target must never see a direct connection')
})

test('the broker stages its TransportConfig proxy + mTLS on every WebSocket wire', async () => {
  const origin = 'https://app.egress-broker.test'
  const proxy: EgressProxy = { protocol: 'http:', host: 'proxy.egress-broker.test', port: 3128 }
  const mtls: MtlsMaterial = { certPath: 'cert.pem', keyPath: 'key.pem', cert: 'CERT', key: 'KEY' }
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: false,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
  }
  const staged: unknown[] = []
  for (const transportConfig of [{ http2: false, proxy, mtls }, { http2: false }]) {
    const broker = new RequestBroker({
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      transportConfig,
      wsTransport: async (_url, _address, _signal, options) => {
        staged.push(options.egress)
        return {
          connected: true,
          upgradeStatus: 101,
          upgradeHeaders: {},
          upgradeHeaderLines: [],
          subprotocol: null,
          frames: [],
          truncatedFrames: 0,
          truncatedBytes: 0,
          captureTruncated: false,
          closeFrameReceived: false,
          closeCode: null,
          closeReason: null,
          error: null,
        }
      },
    })
    try {
      await broker.probeWebsocket(
        { custody: { kind: 'grant' }, origin, pathAndQuery: '/socket' },
        grant,
        AbortSignal.timeout(3_000),
      )
    } finally {
      broker.closeTransport()
    }
  }
  assert.deepEqual(staged, [
    { proxy, mtls },
    { proxy: null, mtls: null },
  ])
})

test('mTLS never silently downgrades: HTTP/1.1 and wss present the configured client certificate', async () => {
  const mtls = mtlsMaterial()
  const peers: Array<string | null> = []
  const upgrades: Upgrade[] = []
  const server = createHttpsServer(
    { cert: mtls.cert, key: mtls.key, requestCert: true, rejectUnauthorized: false },
    (req, res) => {
      const peer = (req.socket as TLSSocket).getPeerCertificate()
      peers.push(typeof peer.subject?.CN === 'string' ? peer.subject.CN : null)
      res.end('ok')
    },
  )
  track(server)
  attachWs(server, upgrades)
  const port = await listen(server)
  const fallbackCalls: string[] = []
  const fallback = (async (url: URL) => {
    fallbackCalls.push(url.href)
    return { status: 200, headers: {}, body: '' }
  }) as Parameters<typeof createHttpTransport>[1]

  const withMtls = createHttpTransport({ http2: false, mtls }, fallback, liveHostRuntime)
  try {
    const res = await withMtls(
      new URL(`https://127.0.0.1:${port}/probe`),
      LOOPBACK,
      AbortSignal.timeout(4_000),
      {
        rejectUnauthorized: false,
        readBody: true,
      },
    )
    assert.equal(res.status, 200)
    assert.equal(res.body, 'ok')
    assert.deepEqual(
      peers,
      [CLIENT_CN],
      'the HTTP/1.1 request presented the configured client certificate',
    )
    assert.deepEqual(
      fallbackCalls,
      [],
      'the cert-less fallback wire is never used for an mTLS https target',
    )
    // Clean twin: plaintext http has no TLS to carry a certificate, so it stays on the default wire.
    await withMtls(new URL(`http://127.0.0.1:${port}/plain`), LOOPBACK, AbortSignal.timeout(4_000))
    assert.deepEqual(fallbackCalls, [`http://127.0.0.1:${port}/plain`])
  } finally {
    withMtls.close()
  }

  const ws = await defaultWsTransport(
    new URL(`https://127.0.0.1:${port}/ws`),
    LOOPBACK,
    AbortSignal.timeout(4_000),
    wireOptions({ proxy: null, mtls }, ['tls-canary']),
  )
  assert.equal(ws.connected, true)
  assert.equal(ws.error, null)
  assert.deepEqual(
    upgrades.map(u => u.peerCn),
    [CLIENT_CN],
    'the wss upgrade presented the client certificate',
  )

  const plain = await defaultWsTransport(
    new URL(`https://127.0.0.1:${port}/ws`),
    LOOPBACK,
    AbortSignal.timeout(4_000),
    wireOptions(DIRECT, ['tls-canary']),
  )
  assert.equal(plain.connected, true)
  assert.equal(
    upgrades[1]!.peerCn,
    null,
    'clean twin: no client certificate when mTLS is not configured',
  )
})
