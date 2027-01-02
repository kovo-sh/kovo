/**
 * Loopback egress proxy tunnel teardown:
 *   - a kill-switch trip severs already-open `CONNECT` tunnels and in-flight plain-HTTP exchanges
 *     (both legs destroyed, `kill_switch_active` recorded, zero upstream bytes after the trip);
 *   - a flow that outlives `DEFAULT_MAX_TUNNEL_LIFETIME_MS` records `tunnel_lifetime_exceeded`
 *     before both legs are destroyed (never a silent close);
 *   - `LoopbackProxyContextBinding.severAll()` / `unregister()` close only that binding's sockets.
 */
import { admitAnyForward, noLabTarget } from './helpers/admit-any-forward.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer as createHttpServer } from 'node:http'
import { connect as netConnect, createServer as createTcpServer } from 'node:net'
import type { AddressInfo, Server as NetServer, Socket } from 'node:net'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { createLoopbackProxy } from '../src/server/boundary/egress/gateway.ts'
import type { EgressPolicy } from '../src/server/boundary/egress/gateway.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { DEFAULT_MAX_TUNNEL_LIFETIME_MS } from '../src/server/run-safety-budgets.ts'

type EgressDenialEvent = Parameters<NonNullable<EgressPolicy['onDenied']>>[0]

/**
 * Grants only the `https:` origin, so a CONNECT tunnel is relayed opaque. With its `http:` twin granted too, a non-TLS
 * first byte would be read as a plaintext WebSocket upgrade instead (`connect-tunnel-cargo.ts`). Each client therefore
 * opens with {@link TLS}: an opaque tunnel that opens with anything else is refused.
 */
const tlsOnly = (origin: string): boolean => origin.startsWith('https:')
/** The content type of a TLS handshake record, which every tunnel client sends first. */
const TLS = '\x16'

async function listen(t: TestContext, server: NetServer): Promise<number> {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(
    () =>
      new Promise<void>(r => {
        ;(server as { closeAllConnections?: () => void }).closeAllConnections?.()
        server.close(() => r())
      }),
  )
  return (server.address() as AddressInfo).port
}

/** Echo server that records every byte it receives (per connection, in arrival order). */
async function startRecordingEcho(t: TestContext): Promise<{ port: number; received: string[] }> {
  const received: string[] = []
  const sockets = new Set<Socket>()
  const server = createTcpServer(sock => {
    sockets.add(sock)
    sock.on('close', () => sockets.delete(sock))
    sock.on('error', () => undefined)
    sock.on('data', d => {
      received.push(d.toString('utf8'))
      sock.write(`ECHO:${d.toString('utf8')}`)
    })
  })
  t.after(() => {
    for (const s of sockets) s.destroy()
  })
  return { port: await listen(t, server), received }
}

/** Opens an authenticated CONNECT tunnel and resolves once `200 Connection Established` arrives. */
async function openTunnel(
  proxyPort: number,
  authority: string,
  authHeader: string,
): Promise<{ socket: Socket; next: () => Promise<string>; closed: Promise<void> }> {
  const socket = netConnect({ host: '127.0.0.1', port: proxyPort })
  socket.on('error', () => undefined)
  // Not `once(socket, 'close')`, which rejects on an `error`: a proxy that closes with bytes unread resets the client.
  const closed = new Promise<void>(resolve => socket.once('close', () => resolve()))
  await once(socket, 'connect')
  socket.write(
    `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\nProxy-Authorization: ${authHeader}\r\n\r\n`,
  )
  const [head] = (await once(socket, 'data')) as [Buffer]
  assert.match(head.toString('utf8'), /^HTTP\/1\.1 200 /)
  const next = async () => {
    const [chunk] = (await once(socket, 'data')) as [Buffer]
    return chunk.toString('utf8')
  }
  return { socket, next, closed }
}

async function within(ms: number, p: Promise<void>, label: string): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    await Promise.race([
      p,
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} did not happen within ${ms}ms`)), ms)
      }),
    ])
  } finally {
    clearTimeout(timer)
  }
}

describe('loopback proxy kill-switch teardown of open flows', () => {
  test('a trip closes an open CONNECT tunnel within 200ms and forwards zero bytes after it', async t => {
    const echo = await startRecordingEcho(t)
    const ks = new GlobalKillSwitch()
    const denials: EgressDenialEvent[] = []
    const proxy = await createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLocalLab: true,
      allowLocalLabOrigin: () => true, // B5: the lab fixture grants its app.local origin explicitly
      allowOrigin: tlsOnly,
      allowConnectPort: port => port === echo.port,
      resolveHost: async () => ['127.0.0.1'],
      killSwitch: ks,
      onDenied: e => denials.push(e),
    })
    t.after(() => proxy.close())

    const tunnel = await openTunnel(proxy.port, `app.local:${echo.port}`, proxy.authorizationHeader)
    tunnel.socket.write(`${TLS}before`)
    assert.equal(await tunnel.next(), `ECHO:${TLS}before`)
    assert.equal(ks.activeControllerCount(), 1, 'open tunnel registers one kill-switch binding')

    ks.trip({ reason: 'operator stop' })
    tunnel.socket.write('after')
    await within(200, tunnel.closed, 'client tunnel close')
    await new Promise(r => setTimeout(r, 20))
    assert.deepEqual(
      echo.received,
      [`${TLS}before`],
      'upstream must receive zero bytes after the trip',
    )
    assert.ok(
      denials.some(d => d.code === 'kill_switch_active'),
      'trip recorded as kill_switch_active',
    )
    assert.equal(ks.activeControllerCount(), 0, 'binding released on close')
  })

  test('a trip destroys an in-flight plain-HTTP exchange and releases its binding', async t => {
    let upstreamClosed = false
    const target = createHttpServer((req, res) => {
      req.socket.once('close', () => {
        upstreamClosed = true
      })
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.write('partial') // never ends: a long-poll the trip must sever
    })
    const targetPort = await listen(t, target)
    const ks = new GlobalKillSwitch()
    const denials: EgressDenialEvent[] = []
    const proxy = await createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLocalLab: true,
      allowLocalLabOrigin: () => true, // B5: the lab fixture grants its app.local origin explicitly
      resolveHost: async () => ['127.0.0.1'],
      killSwitch: ks,
      onDenied: e => denials.push(e),
    })
    t.after(() => proxy.close())

    const client = netConnect({ host: '127.0.0.1', port: proxy.port })
    client.on('error', () => undefined)
    const clientClosed = once(client, 'close').then(() => undefined)
    await once(client, 'connect')
    client.write(
      `GET http://app.local:${targetPort}/poll HTTP/1.1\r\nHost: app.local:${targetPort}\r\n` +
        `Proxy-Authorization: ${proxy.authorizationHeader}\r\n\r\n`,
    )
    const [first] = (await once(client, 'data')) as [Buffer]
    assert.match(first.toString('utf8'), /^HTTP\/1\.1 200 /)
    assert.equal(ks.activeControllerCount(), 1)

    ks.trip({ reason: 'operator stop' })
    await within(200, clientClosed, 'client HTTP socket close')
    await new Promise(r => setTimeout(r, 20))
    assert.equal(upstreamClosed, true, 'upstream leg destroyed on trip')
    assert.ok(denials.some(d => d.code === 'kill_switch_active'))
    assert.equal(ks.activeControllerCount(), 0)
  })
})

describe('loopback proxy tunnel lifetime ceiling', () => {
  test('an open CONNECT tunnel past the ceiling records tunnel_lifetime_exceeded, then closes', async t => {
    const echo = await startRecordingEcho(t)
    const ks = new GlobalKillSwitch()
    const denials: EgressDenialEvent[] = []
    let closedBeforeDenial: boolean | undefined
    let clientClosed = false
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const proxy = await createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLocalLab: true,
      allowLocalLabOrigin: () => true, // B5: the lab fixture grants its app.local origin explicitly
      allowOrigin: tlsOnly,
      allowConnectPort: port => port === echo.port,
      resolveHost: async () => ['127.0.0.1'],
      killSwitch: ks,
      onDenied: e => {
        if (e.code === 'tunnel_lifetime_exceeded') closedBeforeDenial = clientClosed
        denials.push(e)
      },
    })
    t.after(() => proxy.close())

    const tunnel = await openTunnel(proxy.port, `app.local:${echo.port}`, proxy.authorizationHeader)
    void tunnel.closed.then(() => {
      clientClosed = true
    })
    tunnel.socket.write(`${TLS}ping`)
    assert.equal(await tunnel.next(), `ECHO:${TLS}ping`)
    assert.equal(ks.activeControllerCount(), 1)

    t.mock.timers.tick(DEFAULT_MAX_TUNNEL_LIFETIME_MS - 1)
    assert.equal(denials.length, 0, 'no denial before the ceiling')
    t.mock.timers.tick(1)
    await tunnel.closed
    const lifetime = denials.filter(d => d.code === 'tunnel_lifetime_exceeded')
    assert.equal(lifetime.length, 1, 'ceiling recorded as one structured denial')
    assert.equal(lifetime[0]!.origin.includes(String(echo.port)), true)
    assert.equal(closedBeforeDenial, false, 'denial is recorded before the sockets are destroyed')
    assert.equal(ks.activeControllerCount(), 0, 'binding released on close')
  })
})

describe('loopback proxy per-binding socket isolation', () => {
  test('A.severAll() closes A tunnels within 100ms while B keeps echoing; unregister severs too', async t => {
    const echo = await startRecordingEcho(t)
    const proxy = await createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLocalLab: false,
    })
    t.after(() => proxy.close())
    const ctxPolicy = {
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLocalLab: true,
      allowLocalLabOrigin: () => true, // B5: the lab fixture grants its app.local origin explicitly
      allowOrigin: tlsOnly,
      allowConnectPort: (port: number) => port === echo.port,
      resolveHost: async () => ['127.0.0.1'],
    }
    const a = proxy.registerContextPolicy(ctxPolicy)
    const b = proxy.registerContextPolicy(ctxPolicy)

    const tunnelA = await openTunnel(proxy.port, `app.local:${echo.port}`, a.authorizationHeader)
    const tunnelB = await openTunnel(proxy.port, `app.local:${echo.port}`, b.authorizationHeader)
    tunnelA.socket.write(`${TLS}a1`)
    assert.equal(await tunnelA.next(), `ECHO:${TLS}a1`)

    a.severAll()
    await within(100, tunnelA.closed, 'binding A tunnel close')
    tunnelB.socket.write(`${TLS}b1`)
    assert.equal(
      await tunnelB.next(),
      `ECHO:${TLS}b1`,
      'binding B tunnel unaffected by A.severAll()',
    )

    // A stays registered after severAll(): a fresh tunnel still authenticates.
    const tunnelA2 = await openTunnel(proxy.port, `app.local:${echo.port}`, a.authorizationHeader)
    b.unregister()
    await within(100, tunnelB.closed, 'binding B tunnel close on unregister')
    tunnelA2.socket.write(`${TLS}a2`)
    assert.equal(await tunnelA2.next(), `ECHO:${TLS}a2`)
    tunnelA2.socket.destroy()
  })
})
