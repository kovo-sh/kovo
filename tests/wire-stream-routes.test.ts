/**
 * The routes over the one wire opener (`egress/wire-stream.ts`), against real loopback peers (<5s, no internal mocks):
 *   (1) HTTP/2 falls back to HTTP/1.1 only before the request is submitted: a submitted request is sent once;
 *   (2) a pooled session serves only requests with its own certificate verification, and `close()` ends a pending dial;
 *   (3) the egress floor (kill switch, metadata refusal) holds on the HTTP/2 and proxy routes, each with a clean twin;
 *   (4) a multi-megabyte body arrives whole on both routes, and a streamed body is pulled, not hoarded;
 *   (5) `Execution.stop()` closes the pooled sessions of the broker it created.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import type { RequestListener } from 'node:http'
import {
  performServerHandshake,
  type IncomingHttpHeaders,
  type ServerHttp2Stream,
} from 'node:http2'
import { connect, type AddressInfo, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createServer as createTlsServer } from 'node:tls'
import { egressFetchStream } from '../src/server/boundary/egress/gateway.ts'
import { openPinnedWireStream, wireFailureOf } from '../src/server/boundary/egress/wire-stream.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, RawHttpResponse, Transport } from '../src/server/boundary/transport/broker.ts'
import { isTimeoutError } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { TransportConfig } from '../src/server/boundary/transport/transport-config.ts'
import {
  createHttpTransport,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { Execution } from '../src/server/execution.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { trustedLoopbackCert } from './helpers/loopback-tls-cert.ts'
import { withEnv } from './helpers/with-env.ts'

const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const METADATA = { address: '169.254.169.254', family: 4 } as const
const deadline = (): AbortSignal => AbortSignal.timeout(5_000)

/** A loopback TCP peer that hands every accepted socket to `accept` instead of the HTTP/1.1 parser. */
async function rawPeer(t: TestContext, accept: (socket: Socket) => void) {
  const { server, origin } = await listenDisposable(t, () => undefined)
  server.off('connection', server.listeners('connection')[0] as (socket: Socket) => void)
  const peer = { url: new URL(`${origin}/`), dials: 0 }
  server.on('connection', (socket: Socket) => {
    peer.dials += 1
    socket.on('error', () => {})
    accept(socket)
  })
  return peer
}

async function h2cPeer(
  t: TestContext,
  onStream: (stream: ServerHttp2Stream, headers: IncomingHttpHeaders, socket: Socket) => void,
) {
  return rawPeer(t, socket => {
    const session = performServerHandshake(socket)
    session.on('error', () => {})
    session.on('stream', (stream, headers) => {
      stream.on('error', () => {})
      onStream(stream, headers, socket)
    })
  })
}

/** A transport whose direct HTTP/1.1 dial is recorded and answers 299. */
function transportOver(t: TestContext, overrides: Partial<TransportConfig>) {
  const h1: string[] = []
  const direct: Transport = async (_url, _address, _signal, options) => {
    h1.push(options?.method ?? 'GET')
    return { status: 299, headers: {}, body: 'h1' } satisfies RawHttpResponse
  }
  const transport = createHttpTransport(
    resolveTransportConfig({}, overrides),
    direct,
    liveHostRuntime,
  )
  t.after(() => transport.close())
  return { transport, h1 }
}

test('a request the h2 peer already received is reported failed, never sent again over HTTP/1.1', async t => {
  let received = 0
  const peer = await h2cPeer(t, (_stream, _headers, socket) => {
    received += 1
    socket.destroy()
  })
  const { transport, h1 } = transportOver(t, { http2: true })
  await assert.rejects(transport(peer.url, LOOPBACK, deadline(), { method: 'GET' }))
  assert.equal(received, 1)
  assert.deepEqual(h1, [])
})

test('a peer that closes before its SETTINGS frame falls back for every method, a POST included', async t => {
  const peer = await rawPeer(t, socket => socket.once('data', () => socket.end()))
  for (const method of ['GET', 'POST']) {
    const { transport, h1 } = transportOver(t, { http2: true })
    const res = await transport(peer.url, LOOPBACK, deadline(), { method })
    assert.equal(res.status, 299)
    assert.deepEqual(h1, [method])
  }
  assert.equal(peer.dials, 2)
})

test('a stream the peer closes cleanly before any response header settles as a typed non-timeout failure', async t => {
  const peer = await h2cPeer(t, stream => stream.close(0 /* NGHTTP2_NO_ERROR */))
  const { transport, h1 } = transportOver(t, { http2: true })
  await assert.rejects(transport(peer.url, LOOPBACK, deadline(), {}), (err: unknown) => {
    assert.equal(wireFailureOf(err), 'h2_stream_closed_before_headers')
    assert.equal(isTimeoutError(err), false)
    return true
  })
  assert.deepEqual(h1, [])
})

test('a session opened without certificate verification never serves a request that asks for it', async t => {
  const other = trustedLoopbackCert(t, 'DNS:elsewhere.test')
  // Never bound itself: it only wraps the sockets the disposable peer accepts.
  const secure = createTlsServer({ ...other, ALPNProtocols: ['h2'] }, socket => {
    socket.on('error', () => {})
    const session = performServerHandshake(socket)
    session.on('error', () => {})
    session.on('stream', stream => {
      stream.on('error', () => {})
      stream.respond({ ':status': 200 })
      stream.end('ok')
    })
  })
  const peer = await rawPeer(t, socket => void secure.emit('connection', socket))
  const url = new URL(`https://localhost:${peer.url.port}/`)
  const { transport, h1 } = transportOver(t, { http2: true })
  const get = async (rejectUnauthorized: boolean) =>
    (await transport(url, LOOPBACK, deadline(), { rejectUnauthorized })).status
  assert.equal(await get(false), 200)
  assert.equal(await get(false), 200)
  assert.equal(peer.dials, 1, 'the unverified session is pooled')
  // The verified dial fails its handshake, so the request goes to the (equally verifying) direct dial.
  assert.equal(await get(true), 299)
  assert.deepEqual(h1, ['GET'])
  assert.equal(peer.dials, 2)
})

test('close() ends a dial still waiting for the peer, without an HTTP/1.1 retry', async t => {
  let accepted!: () => void
  const dialed = new Promise<void>(resolve => (accepted = resolve))
  const peer = await rawPeer(t, () => accepted())
  const { transport, h1 } = transportOver(t, { http2: true })
  const call = transport(peer.url, LOOPBACK, deadline(), {})
  const refused = assert.rejects(call, /HTTP transport closed/)
  await dialed
  transport.close()
  await refused
  assert.deepEqual(h1, [])
})

test('the egress floor holds on the h2 and proxy routes: kill switch and metadata refusal, with clean twins', async t => {
  const h2 = await h2cPeer(t, stream => {
    stream.respond({ ':status': 200 })
    stream.end('ok')
  })
  let proxied = 0
  const proxy = await listenDisposable(t, (_req, res) => {
    proxied += 1
    res.end('ok')
  })
  const port = Number(new URL(proxy.origin).port)
  const routes = [
    { config: { http2: true }, reached: () => h2.dials },
    {
      config: { proxy: { protocol: 'http:', host: '127.0.0.1', port } },
      reached: () => proxied,
    },
  ] as const
  for (const { config, reached } of routes) {
    const { transport, h1 } = transportOver(t, config)
    const killSwitch = new GlobalKillSwitch()
    killSwitch.trip({ reason: 'operator stop' })
    await assert.rejects(transport(h2.url, LOOPBACK, deadline(), { killSwitch }), {
      name: 'KillSwitchTrippedError',
    })
    await assert.rejects(transport(h2.url, METADATA, deadline(), {}), { code: 'metadata_blocked' })
    assert.equal(reached(), 0, 'a refused dial opens no socket')
    const clean = { killSwitch: new GlobalKillSwitch() }
    assert.equal((await transport(h2.url, LOOPBACK, deadline(), clean)).status, 200)
    assert.equal(reached(), 1)
    assert.deepEqual(h1, [])
  }
  const direct = { rejectUnauthorized: true, proxy: null, mtls: null, alpn: null }
  await assert.rejects(openPinnedWireStream(h2.url, METADATA, deadline(), direct), {
    code: 'metadata_blocked',
  })
})

test('a multi-megabyte body arrives whole over h2 and through a proxy', async t => {
  const body = 'x'.repeat(2_400_000)
  const h2 = await h2cPeer(t, stream => {
    stream.respond({ ':status': 200, 'content-type': 'text/plain' })
    stream.end(body)
  })
  const proxy = await listenDisposable(t, (_req, res) => void res.end(body))
  const port = Number(new URL(proxy.origin).port)
  for (const config of [
    { http2: true },
    { proxy: { protocol: 'http:', host: '127.0.0.1', port } },
  ] as const) {
    const { transport } = transportOver(t, config)
    const res = await transport(h2.url, LOOPBACK, deadline(), { readBody: true })
    assert.equal(res.bodyTruncated, false)
    assert.equal(res.body, body)
  }
})

test('an https: proxy named by an IPv6 literal tunnels to the target', async t => {
  const pem = trustedLoopbackCert(t, 'IP:::1')
  const target = await listenDisposable(t, (_req, res) => void res.end('ok'))
  const proxy = createTlsServer(pem, client => {
    client.on('error', () => {})
    client.once('data', head => {
      const [, port] = /^CONNECT 127\.0\.0\.1:(\d+) /.exec(head.toString('latin1')) ?? []
      const upstream = connect(Number(port), '127.0.0.1', () => {
        client.write('HTTP/1.1 200 OK\r\n\r\n')
        client.pipe(upstream).pipe(client)
      })
      upstream.on('error', () => client.destroy())
      client.once('close', () => upstream.destroy())
    })
  })
  proxy.listen(0, '::1')
  await once(proxy, 'listening')
  t.after(() => proxy.close())
  const port = (proxy.address() as AddressInfo).port
  const socket = await openPinnedWireStream(new URL(target.origin), LOOPBACK, deadline(), {
    ...{ rejectUnauthorized: true, mtls: null, alpn: null },
    proxy: { protocol: 'https:', host: '::1', port },
  })
  socket.write('GET / HTTP/1.1\r\nHost: t.test\r\nConnection: close\r\n\r\n')
  let answer = ''
  for await (const chunk of socket) answer += String(chunk)
  assert.match(answer, /^HTTP\/1\.1 200 OK/)
})

/** Stream `path` of a loopback origin through `egressFetchStream` under `timeoutMs`. */
async function streamOf(t: TestContext, handler: RequestListener, timeoutMs: number) {
  const { origin } = await listenDisposable(t, handler)
  const policy = { allowLoopbackOrigin: (o: string) => o === origin, timeoutMs }
  const res = await egressFetchStream(`${origin}/`, {}, policy)
  assert.ok(res.body)
  return res.body.getReader()
}

test('a streamed body is pulled: an unread one stalls the sender, and cancel closes the wire', async t => {
  const chunk = Buffer.alloc(256 * 1024, 0x61)
  let stalled!: () => void
  const senderStalled = new Promise<void>(resolve => (stalled = resolve))
  let closed!: () => void
  const wireClosed = new Promise<void>(resolve => (closed = resolve))
  const reader = await streamOf(
    t,
    (_req, res) => {
      res.once('close', closed)
      const pump = (): void => {
        // A sender that hears no `drain` for a while is held back by the unread stream.
        while (res.write(chunk)) continue
        const idle = setTimeout(stalled, 250)
        res.once('drain', () => {
          clearTimeout(idle)
          pump()
        })
      }
      pump()
    },
    3_000,
  )
  const first = await reader.read()
  assert.equal(first.done, false)
  await senderStalled
  await reader.cancel()
  await wireClosed
})

test('the header timeout does not cut a stream that is slow after its headers', async t => {
  const reader = await streamOf(
    t,
    (_req, res) => {
      res.write('one')
      setTimeout(() => res.end('two'), 600)
    },
    200,
  )
  let text = ''
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    text += Buffer.from(value).toString()
  }
  assert.equal(text, 'onetwo')
})

test('Execution.stop() closes the h2 sessions of the broker it created, never those of a supplied one', async t => {
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_HTTP2: '1' }, async () => {
    for (const supplied of [false, true]) {
      const wires: Socket[] = []
      const peer = await h2cPeer(t, (stream, _headers, socket) => {
        wires.push(socket)
        stream.respond({ ':status': 200 })
        stream.end('ok')
      })
      const dir = mkdtempSync(join(tmpdir(), 'kovo-owned-broker-'))
      const store = new Store(dir)
      t.after(() => {
        store.close()
        rmSync(dir, { recursive: true, force: true })
      })
      const mine = supplied ? { broker: new RequestBroker() } : {}
      const execution = new Execution(store, { deterministicOnly: true, ...mine })
      t.after(() => execution.broker.closeTransport())
      const request = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: peer.url.origin,
        method: 'GET',
        pathAndQuery: '/',
      } as const
      const grant: Grant = {
        origin: peer.url.origin,
        tier: 1,
        allowLocalLab: true,
        canRead: () => true,
        audit: () => {},
      }
      const send = () => execution.broker.executeHttp(request, grant, deadline())
      assert.equal((await send()).status, 200)
      const [wire] = wires
      assert.ok(wire)
      const ended = once(wire, 'close')
      await execution.stop()
      if (!supplied) {
        await ended
        continue
      }
      assert.equal((await send()).status, 200)
      assert.equal(peer.dials, 1, 'the supplied broker kept its pooled session')
    }
  })
})
