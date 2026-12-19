/**
 * Rung-1 loopback guards for the RequestBroker Layer-1 socket plumbing and header builders:
 *  - `SocketReader.takeBuffered()` hands the socket off (no orphaned `data` listener that keeps
 *    concatenating every later chunk, and leftover handshake bytes reach the next consumer);
 *  - a failed SOCKS5 / HTTP CONNECT handshake (refusal, 407, deadline abort) destroys the socket;
 *  - operator display-case profile headers (`Accept`) never collide with lowercase defaults.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, connect as netConnect } from 'node:net'
import type { Server, Socket } from 'node:net'
import { test } from 'node:test'
import {
  httpProxyTunnel,
  openStream,
  socks5Tunnel,
  SocketReader,
} from '../src/server/boundary/transport/transport-socket.ts'
import { buildH2RequestHeaders, h2Headers } from '../src/server/boundary/transport/transport-h2.ts'
import { buildProxyHttp1Headers } from '../src/server/boundary/transport/transport-proxy-h1.ts'
import { resolveTransportConfig } from '../src/server/boundary/transport/transport.ts'
import type { EgressProxy } from '../src/server/boundary/transport/transport-config.ts'

type Loopback = { server: Server; port: number; closed: Promise<void>[]; peers: Set<Socket> }

/** Loopback "proxy" that runs `onConn` per client and records when each server-side socket closes. */
async function loopback(onConn: (socket: Socket) => void): Promise<Loopback> {
  const closed: Promise<void>[] = []
  const peers = new Set<Socket>()
  const server = createServer(socket => {
    peers.add(socket)
    closed.push(once(socket, 'close').then(() => undefined))
    socket.on('error', () => {})
    onConn(socket)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const addr = server.address()
  if (!addr || typeof addr === 'string') throw new Error('no loopback address')
  return { server, port: addr.port, closed, peers }
}

async function dial(port: number): Promise<Socket> {
  const socket = netConnect({ host: '127.0.0.1', port })
  await once(socket, 'connect')
  return socket
}

function stop(lb: Loopback): Promise<void> {
  for (const peer of lb.peers) peer.destroy()
  return new Promise(resolve => lb.server.close(() => resolve()))
}

const proxyAt = (protocol: EgressProxy['protocol'], port: number): EgressProxy => ({
  protocol,
  host: '127.0.0.1',
  port,
})

test('takeBuffered detaches the reader so later chunks are not hoarded and leftovers flow', async t => {
  const lb = await loopback(socket => {
    socket.write('HTTP/1.1 200 Connection established\r\n\r\nLEFT')
    setTimeout(() => socket.write('MORE'), 20)
  })
  t.after(() => stop(lb))
  const socket = await dial(lb.port)
  t.after(() => socket.destroy())
  const signal = AbortSignal.timeout(2_000)
  const tunneled = await httpProxyTunnel(
    socket,
    { address: '127.0.0.1', port: 443 },
    proxyAt('http:', lb.port),
    signal,
  )
  assert.equal(
    tunneled.listenerCount('data'),
    0,
    'reader data listener must be removed on hand-off',
  )
  let received = ''
  tunneled.on('data', (chunk: Buffer) => {
    received += chunk.toString('latin1')
  })
  while (received !== 'LEFTMORE') {
    await new Promise(resolve => setTimeout(resolve, 5))
    if (signal.aborted) assert.fail(`consumer saw ${JSON.stringify(received)}`)
  }
})

test('takeBuffered on a raw SocketReader returns leftover and releases the socket', async t => {
  const lb = await loopback(socket => socket.write('HEAD\r\n\r\nTAIL'))
  t.after(() => stop(lb))
  const socket = await dial(lb.port)
  t.after(() => socket.destroy())
  const reader = new SocketReader(socket)
  const head = await reader.readUntil('\r\n\r\n', 1024, AbortSignal.timeout(2_000))
  assert.equal(head, 'HEAD\r\n\r\n')
  // Give TAIL a chance to land in the reader buffer if it arrived in a separate chunk.
  await new Promise(resolve => setTimeout(resolve, 20))
  assert.equal(reader.takeBuffered().toString('latin1'), 'TAIL')
  assert.equal(socket.listenerCount('data'), 0)
})

test('HTTP CONNECT 407 destroys the proxy socket', async t => {
  const lb = await loopback(socket =>
    socket.once('data', () => socket.write('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n')),
  )
  t.after(() => stop(lb))
  const socket = await dial(lb.port)
  await assert.rejects(
    httpProxyTunnel(
      socket,
      { address: '127.0.0.1', port: 443 },
      proxyAt('http:', lb.port),
      AbortSignal.timeout(2_000),
    ),
    /status 407/,
  )
  assert.equal(socket.destroyed, true)
  await lb.closed[0]
})

test('SOCKS5 method refusal destroys the proxy socket', async t => {
  const lb = await loopback(socket =>
    socket.once('data', () => socket.write(Buffer.from([0x05, 0xff]))),
  )
  t.after(() => stop(lb))
  const socket = await dial(lb.port)
  await assert.rejects(
    socks5Tunnel(
      socket,
      { address: '127.0.0.1', port: 443 },
      proxyAt('socks5:', lb.port),
      AbortSignal.timeout(2_000),
    ),
    /rejected all authentication methods/,
  )
  assert.equal(socket.destroyed, true)
  await lb.closed[0]
})

test('openStream releases the proxy connection when the CONNECT deadline aborts', async t => {
  // Silent proxy: drains the CONNECT request but never answers it.
  const lb = await loopback(socket => socket.resume())
  t.after(() => stop(lb))
  const controller = new AbortController()
  setTimeout(() => controller.abort(new Error('deadline')), 50)
  await assert.rejects(
    openStream(new URL('https://t.test/'), { address: '127.0.0.1', family: 4 }, controller.signal, {
      rejectUnauthorized: true,
      proxy: proxyAt('http:', lb.port),
    }),
    /deadline/,
  )
  // The server-side socket only closes once the client destroyed its end (no leaked fd).
  await lb.closed[0]
})

test('display-case authorized headers do not collide with lowercase defaults (h2 + HTTP/1.1)', () => {
  const config = resolveTransportConfig({
    KOVO_AUTHORIZED_HEADERS: JSON.stringify({ Accept: 'application/xml', 'Accept-Language': 'en' }),
  })
  const h2 = buildH2RequestHeaders(config, { headers: {} })
  assert.equal(h2.accept, 'application/xml')
  assert.equal(h2['accept-language'], 'en')
  assert.equal(h2.Accept, undefined)
  const wire = h2Headers(new URL('https://t.test/x'), 'GET', h2)
  assert.equal(wire.accept, 'application/xml')

  const h1 = buildProxyHttp1Headers(config, { headers: { accept: 'text/plain' } })
  const acceptKeys = Object.keys(h1).filter(k => k.toLowerCase() === 'accept')
  assert.deepEqual(acceptKeys, ['accept'])
  assert.equal(h1.accept, 'text/plain', 'caller header still wins over the profile gap fill')
})
