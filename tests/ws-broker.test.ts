/**
 * Hermetic loopback tests for the host-brokered GraphQL-over-WebSocket transport (`WsBroker`):
 *   1. `graphql-ws` connection_init -> ack -> subscribe -> next -> complete with persona credential
 *      injection (upgrade headers, same-origin Origin, init payload) and secret scrubbing;
 *   2. `subscriptions-transport-ws` (legacy dialect) keepalive + data + complete round trip;
 *   3. fail-closed scope: cross-origin target, non-WS scheme, and DNS-rebind to loopback;
 *   4. AbortSignal / broker `close()` teardown with zero open server-side sockets.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders, Server } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { test } from 'node:test'
import { EgressDeniedError } from '../src/server/boundary/egress/gateway.ts'
import { WsBroker } from '../src/server/boundary/transport/index.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BEARER = 'tok-bearer-7f3a9c1e5d'
const COOKIE_SID = 'sid-cookie-2b8e4f6a1c'
const INIT_TOKEN = 'init-token-9d4c7a2e6b'

function serverFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  const header =
    payload.length < 126
      ? Buffer.from([0x81, payload.length])
      : Buffer.from([0x81, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([header, payload])
}

/** Minimal masked-client-frame parser (text + close opcodes only; test payloads are < 64 KiB). */
function takeClientFrames(state: { buf: Buffer }): Array<{ opcode: number; text: string }> {
  const out: Array<{ opcode: number; text: string }> = []
  for (;;) {
    const { buf } = state
    if (buf.length < 2) return out
    let len = buf[1]! & 0x7f
    let off = 2
    if (len === 126) {
      if (buf.length < 4) return out
      len = buf.readUInt16BE(2)
      off = 4
    }
    if (buf.length < off + 4 + len) return out
    const mask = buf.subarray(off, off + 4)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = buf[off + 4 + i]! ^ mask[i % 4]!
    out.push({ opcode: buf[0]! & 0x0f, text: data.toString('utf8') })
    state.buf = buf.subarray(off + 4 + len)
  }
}

interface Loopback {
  server: Server
  port: number
  upgrades: IncomingHttpHeaders[]
  received: unknown[]
  sockets: Set<Socket>
  close(): Promise<void>
}

type Script = (msg: Record<string, unknown>, send: (frame: unknown) => void) => void

async function startLoopback(subprotocol: string, script: Script): Promise<Loopback> {
  const upgrades: IncomingHttpHeaders[] = []
  const received: unknown[] = []
  const sockets = new Set<Socket>()
  const server = createServer((_req, res) => res.writeHead(426).end())
  server.on('upgrade', (req, socket: Socket) => {
    upgrades.push(req.headers)
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        `Sec-WebSocket-Protocol: ${subprotocol}`,
        '',
        '',
      ].join('\r\n'),
    )
    const state = { buf: Buffer.alloc(0) }
    const send = (frame: unknown): void => {
      if (!socket.destroyed) socket.write(serverFrame(JSON.stringify(frame)))
    }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const frame of takeClientFrames(state)) {
        if (frame.opcode === 0x8) {
          socket.end()
          continue
        }
        const msg = JSON.parse(frame.text) as Record<string, unknown>
        received.push(msg)
        script(msg, send)
      }
    })
    socket.on('error', () => socket.destroy())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  return {
    server,
    port,
    upgrades,
    received,
    sockets,
    async close() {
      for (const s of sockets) s.destroy()
      server.close()
      await once(server, 'close')
    },
  }
}

async function waitFor(predicate: () => boolean): Promise<void> {
  const until = Date.now() + 5_000
  while (!predicate()) {
    if (Date.now() > until) throw new Error('condition not met before deadline')
    await new Promise(resolve => setTimeout(resolve, 10))
  }
}

function loopbackBroker(port: number): WsBroker {
  return new WsBroker({
    allowedOrigins: [`http://127.0.0.1:${port}`],
    egress: { allowedLoopbackOnlyHosts: ['127.0.0.1'] },
    secrets: [{ value: COOKIE_SID, placeholder: '[persona:alice:cookie]' }],
  })
}

test('graphql-ws round trip injects persona credentials and scrubs every recorded frame', async () => {
  const lb = await startLoopback('graphql-transport-ws', (msg, send) => {
    if (msg.type === 'connection_init') send({ type: 'connection_ack' })
    if (msg.type === 'subscribe') {
      send({ type: 'ping' })
      // The server reflects the custody token back: the broker must never surface it raw.
      send({ id: msg.id, type: 'next', payload: { data: { onEvent: { echo: INIT_TOKEN, n: 1 } } } })
      send({ id: msg.id, type: 'next', payload: { data: { onEvent: { echo: BEARER, n: 2 } } } })
      send({ id: msg.id, type: 'complete' })
    }
  })
  try {
    const result = await loopbackBroker(lb.port).subscribe({
      target: `ws://127.0.0.1:${lb.port}/graphql`,
      dialect: 'graphql-ws',
      query: 'subscription OnEvent { onEvent { n } }',
      credential: {
        headers: { Authorization: `Bearer ${BEARER}`, Origin: 'https://cross-site.invalid' },
        cookie: `sid=${COOKIE_SID}`,
        initPayload: { authToken: INIT_TOKEN },
      },
    })
    assert.equal(result.outcome, 'completed')
    assert.equal(result.nextCount, 2)
    assert.equal(result.subprotocol, 'graphql-transport-ws')
    assert.equal(result.upgradeStatus, 101)
    assert.equal(result.truncatedBytes, 0)

    const [upgrade] = lb.upgrades
    assert.ok(upgrade)
    assert.equal(upgrade.authorization, `Bearer ${BEARER}`)
    assert.equal(upgrade.cookie, `sid=${COOKIE_SID}`)
    assert.equal(
      upgrade.origin,
      `http://127.0.0.1:${lb.port}`,
      'same-origin Origin overrides caller value',
    )
    assert.equal(upgrade['sec-websocket-protocol'], 'graphql-transport-ws')
    assert.deepEqual(lb.received[0], {
      type: 'connection_init',
      payload: { authToken: INIT_TOKEN },
    })
    await waitFor(() => lb.received.length >= 3)
    assert.deepEqual(
      lb.received.map(m => (m as { type: string }).type),
      ['connection_init', 'subscribe', 'pong'],
    )

    assert.deepEqual(
      result.frames.map(f => `${f.direction}:${f.type}`),
      [
        'sent:connection_init',
        'received:connection_ack',
        'sent:subscribe',
        'received:ping',
        'sent:pong',
        'received:next',
        'received:next',
        'received:complete',
      ],
    )
    const serialized = JSON.stringify(result)
    for (const secret of [BEARER, COOKIE_SID, INIT_TOKEN]) {
      assert.ok(!serialized.includes(secret), 'raw credential leaked into recorded frames')
    }
    assert.ok(
      result.frames.every(f => typeof f.timestampMs === 'number' && f.payloadPreview.length > 0),
    )
    assert.ok(result.frames.filter(f => f.direction === 'received').every(f => f.status === 'ok'))
  } finally {
    await lb.close()
  }
})

test('subscriptions-transport-ws dialect handles keepalive, data, and complete frames', async () => {
  const lb = await startLoopback('graphql-ws', (msg, send) => {
    if (msg.type === 'connection_init') {
      send({ type: 'connection_ack' })
      send({ type: 'ka' })
    }
    if (msg.type === 'start') {
      send({ id: msg.id, type: 'data', payload: { data: { onEvent: { n: 1 } } } })
      send({ id: msg.id, type: 'complete' })
    }
  })
  try {
    const result = await loopbackBroker(lb.port).subscribe({
      target: `ws://127.0.0.1:${lb.port}/subscriptions`,
      dialect: 'subscriptions-transport-ws',
      query: 'subscription { onEvent { n } }',
    })
    assert.equal(result.outcome, 'completed')
    assert.equal(result.nextCount, 1)
    assert.equal(lb.upgrades[0]?.['sec-websocket-protocol'], 'graphql-ws')
    await waitFor(() => lb.received.length >= 3)
    assert.deepEqual(
      lb.received.map(m => (m as { type: string }).type),
      ['connection_init', 'start', 'connection_terminate'],
    )
  } finally {
    await lb.close()
  }
})

test('out-of-scope targets fail closed before any upgrade is attempted', async () => {
  const lb = await startLoopback('graphql-transport-ws', () => {})
  try {
    const broker = loopbackBroker(lb.port + 1)
    const base = { dialect: 'graphql-ws' as const, query: 'subscription { a }' }
    await assert.rejects(
      broker.subscribe({ ...base, target: `ws://127.0.0.1:${lb.port}/graphql` }),
      (err: unknown) => err instanceof EgressDeniedError && err.code === 'scope_denied',
    )
    await assert.rejects(
      broker.subscribe({ ...base, target: `http://127.0.0.1:${lb.port + 1}/graphql` }),
      (err: unknown) => err instanceof EgressDeniedError && err.code === 'scheme_blocked',
    )
    // DNS rebinding: an allowlisted public-looking name that resolves to loopback is refused.
    const rebind = new WsBroker({
      allowedOrigins: [`http://app.example.test:${lb.port}`],
      egress: { resolveHost: async () => ['127.0.0.1'], allowedLoopbackOnlyHosts: ['127.0.0.1'] },
    })
    await assert.rejects(
      rebind.subscribe({ ...base, target: `ws://app.example.test:${lb.port}/graphql` }),
      (err: unknown) => err instanceof EgressDeniedError,
    )
    assert.equal(lb.upgrades.length, 0)
  } finally {
    await lb.close()
  }
})

test('AbortSignal and broker close() tear down sockets with zero leaked handles', async () => {
  const lb = await startLoopback('graphql-transport-ws', (msg, send) => {
    if (msg.type === 'connection_init') send({ type: 'connection_ack' })
    // Never answers `subscribe`: the conversation only ends via abort / close.
  })
  try {
    const broker = loopbackBroker(lb.port)
    const base = {
      target: `ws://127.0.0.1:${lb.port}/graphql`,
      dialect: 'graphql-ws' as const,
      query: 'subscription { a }',
    }
    const controller = new AbortController()
    const aborted = broker.subscribe({ ...base, signal: controller.signal })
    await waitFor(() => lb.received.some(m => (m as { type: string }).type === 'subscribe'))
    controller.abort()
    const abortedResult = await aborted
    assert.equal(abortedResult.outcome, 'aborted')
    await waitFor(() => lb.sockets.size === 0)

    const pending = broker.subscribe(base)
    await waitFor(
      () => lb.received.filter(m => (m as { type: string }).type === 'subscribe').length === 2,
    )
    broker.close()
    const closedResult = await pending
    assert.equal(closedResult.outcome, 'closed')
    await waitFor(() => lb.sockets.size === 0)

    const preAborted = await broker.subscribe({ ...base, signal: AbortSignal.abort() })
    assert.equal(preAborted.outcome, 'aborted')
    assert.equal(lb.upgrades.length, 2, 'pre-aborted request never dials')
  } finally {
    await lb.close()
  }
})
