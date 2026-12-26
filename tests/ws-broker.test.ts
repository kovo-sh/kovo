/**
 * Hermetic loopback tests for the GraphQL-over-WebSocket subscription conversation on the single brokered
 * WebSocket path (`RequestBroker.probeWebsocket` + `graphqlSubscription` -> `ws` Transport ->
 * `runGraphqlWsExchange`):
 *   1. `graphql-ws` init -> ack -> subscribe -> ping/pong -> next -> complete with vault persona headers,
 *      same-origin Origin, forced dialect subprotocol, and redaction of every recorded frame;
 *   2. `subscriptions-transport-ws` (legacy dialect) keepalive + data + complete + terminate;
 *   3. `untilFirstNext` client stop and wire-deadline cut with zero leaked sockets;
 *   4. fail-closed frame budget (truncation counted) and fail-closed admission (bad plan, out of scope),
 *      and a byte-budget cut that keeps the events already read;
 *   5. an upgrade that opens no conversation: a client-failed `101` names its reason, an HTTP refusal is no error.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders, Server } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { mock, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BEARER = 'tok-bearer-7f3a9c1e5d'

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

/** `subprotocol` may depend on the client offer (`''` = answer without a subprotocol). */
async function startLoopback(
  subprotocol: string | ((offer: string | undefined) => string),
  script: Script,
): Promise<Loopback> {
  const upgrades: IncomingHttpHeaders[] = []
  const received: unknown[] = []
  const sockets = new Set<Socket>()
  const server = createServer((_req, res) => res.writeHead(426).end())
  server.on('upgrade', (req, socket: Socket) => {
    upgrades.push(req.headers)
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    const offer = req.headers['sec-websocket-protocol']
    const accepted = typeof subprotocol === 'function' ? subprotocol(offer) : subprotocol
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        ...(accepted ? [`Sec-WebSocket-Protocol: ${accepted}`] : []),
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

function labGrant(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>([
    [
      'alice',
      {
        id: 'p-alice',
        handle: 'alice',
        roleLabel: 'Alice',
        authKind: 'bearer',
        headerName: 'Authorization',
        originAllowlist: [origin],
        secret: BEARER,
        canaryMarkers: [],
      },
    ],
  ])
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    personas,
    canRead: o => o === origin,
    audit: () => {},
  }
}

async function withLab<T>(fn: (broker: RequestBroker) => Promise<T>): Promise<T> {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  return await fn(new RequestBroker({ rejectUnauthorized: false }))
}

const types = (msgs: unknown[]): string[] => msgs.map(m => (m as { type: string }).type)

test('graphql-ws round trip rides the broker: vault persona headers, forced subprotocol, redacted frames', async () => {
  const lb = await startLoopback('graphql-transport-ws', (msg, send) => {
    if (msg.type === 'connection_init') send({ type: 'connection_ack' })
    if (msg.type === 'subscribe') {
      send({ type: 'ping' })
      // The server reflects the custody token back: the broker must never surface it raw.
      send({ id: msg.id, type: 'next', payload: { data: { onEvent: { echo: BEARER, n: 1 } } } })
      send({ id: msg.id, type: 'next', payload: { data: { onEvent: { n: 2 } } } })
      send({ id: msg.id, type: 'complete' })
    }
  })
  const origin = `http://127.0.0.1:${lb.port}`
  try {
    const result = await withLab(broker =>
      broker.probeWebsocket(
        {
          custody: { kind: 'grant' },
          origin,
          pathAndQuery: '/graphql',
          persona: 'alice',
          subprotocols: ['caller-offer'],
          graphqlSubscription: {
            dialect: 'graphql-ws',
            query: 'subscription OnEvent { onEvent { n } }',
          },
        },
        labGrant(origin),
        AbortSignal.timeout(10_000),
      ),
    )
    assert.deepEqual(result.graphqlWs, {
      dialect: 'graphql-ws',
      end: { kind: 'server_complete' },
      acked: true,
      nextCount: 2,
      truncatedFrames: 0,
      truncatedBytes: 0,
    })
    assert.equal(result.connected, true)
    assert.equal(result.subprotocol, 'graphql-transport-ws')
    assert.equal(result.upgradeStatus, 101)

    const [upgrade] = lb.upgrades
    assert.ok(upgrade)
    assert.equal(
      upgrade.authorization,
      `Bearer ${BEARER}`,
      'vault persona header injected on upgrade',
    )
    assert.equal(upgrade.origin, origin, 'same-origin Origin')
    assert.equal(
      upgrade['sec-websocket-protocol'],
      'graphql-transport-ws',
      'dialect replaces caller offer',
    )
    await waitFor(() => lb.received.length >= 3)
    assert.deepEqual(types(lb.received), ['connection_init', 'subscribe', 'pong'])

    assert.deepEqual(
      result.frames.map(f => `${f.direction}:${(JSON.parse(f.data) as { type: string }).type}`),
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
    assert.ok(!JSON.stringify(result).includes(BEARER), 'raw credential leaked into the result')
  } finally {
    await lb.close()
  }
})

test('subscriptions-transport-ws dialect handles keepalive, data, complete, and terminate', async () => {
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
  const origin = `http://127.0.0.1:${lb.port}`
  try {
    const result = await withLab(broker =>
      broker.probeWebsocket(
        {
          custody: { kind: 'grant' },
          origin,
          pathAndQuery: '/subscriptions',
          graphqlSubscription: {
            dialect: 'subscriptions-transport-ws',
            query: 'subscription { onEvent { n } }',
          },
        },
        labGrant(origin),
        AbortSignal.timeout(10_000),
      ),
    )
    assert.deepEqual(result.graphqlWs?.end, { kind: 'server_complete' })
    assert.equal(result.captureTruncated, false)
    assert.equal(result.graphqlWs?.nextCount, 1)
    assert.equal(lb.upgrades[0]?.['sec-websocket-protocol'], 'graphql-ws')
    await waitFor(() => lb.received.length >= 3)
    assert.deepEqual(types(lb.received), ['connection_init', 'start', 'connection_terminate'])
  } finally {
    await lb.close()
  }
})

test('untilFirstNext completes after one event; a silent server ends on the wire deadline', async () => {
  const lb = await startLoopback('graphql-transport-ws', (msg, send) => {
    if (msg.type === 'connection_init') send({ type: 'connection_ack' })
    if (msg.type === 'subscribe' && (msg.payload as { query: string }).query.includes('stream')) {
      send({ id: msg.id, type: 'next', payload: { data: { stream: 1 } } })
      send({ id: msg.id, type: 'next', payload: { data: { stream: 2 } } })
    }
    // `silent` subscriptions are never answered: only the deadline ends them. Freezing the wall clock pins
    // the loaded-gate race (libuv timers run off the cached loop time, so the read wait can expire before
    // `Date.now()` reaches the conversation deadline): the outcome must come from session state, not the clock.
    if (msg.type === 'subscribe' && (msg.payload as { query: string }).query.includes('silent')) {
      const frozen = Date.now()
      mock.method(Date, 'now', () => frozen)
    }
  })
  const origin = `http://127.0.0.1:${lb.port}`
  try {
    await withLab(async broker => {
      const first = await broker.probeWebsocket(
        {
          custody: { kind: 'grant' },
          origin,
          pathAndQuery: '/graphql',
          graphqlSubscription: {
            dialect: 'graphql-ws',
            query: 'subscription { stream }',
            untilFirstNext: true,
          },
        },
        labGrant(origin),
        AbortSignal.timeout(10_000),
      )
      assert.deepEqual(first.graphqlWs?.end, { kind: 'client_stop', after: 'first_next' })
      assert.equal(first.captureTruncated, true, 'later events are unseen')
      assert.equal(first.graphqlWs?.nextCount, 1)
      await waitFor(() => types(lb.received).includes('complete'))

      const silent = await broker
        .probeWebsocket(
          {
            custody: { kind: 'grant' },
            origin,
            pathAndQuery: '/graphql',
            timeoutMs: 600,
            graphqlSubscription: { dialect: 'graphql-ws', query: 'subscription { silent }' },
          },
          labGrant(origin),
          AbortSignal.timeout(10_000),
        )
        .finally(() => mock.restoreAll())
      assert.deepEqual(silent.graphqlWs?.end, { kind: 'cut', by: 'duration_window' })
      assert.equal(silent.captureTruncated, true)
      assert.equal(silent.graphqlWs?.acked, true)
    })
    await waitFor(() => lb.sockets.size === 0)
  } finally {
    await lb.close()
  }
})

test('frame budget fails closed with counted truncation; invalid plans and out-of-scope origins are denied', async () => {
  const lb = await startLoopback('graphql-transport-ws', (msg, send) => {
    if (msg.type === 'connection_init') send({ type: 'connection_ack' })
    if (msg.type === 'subscribe') send({ id: msg.id, type: 'next', payload: { data: { a: 1 } } })
  })
  const origin = `http://127.0.0.1:${lb.port}`
  try {
    await withLab(async broker => {
      const plan = { dialect: 'graphql-ws' as const, query: 'subscription { a }' }
      // maxFrames 1 -> 2 recorded frames (init + ack); the subscribe frame exhausts the budget.
      const capped = await broker.probeWebsocket(
        {
          custody: { kind: 'grant' },
          origin,
          pathAndQuery: '/graphql',
          maxFrames: 1,
          graphqlSubscription: plan,
        },
        labGrant(origin),
        AbortSignal.timeout(10_000),
      )
      assert.deepEqual(capped.graphqlWs?.end, { kind: 'cut', by: 'event_budget' })
      assert.equal(capped.graphqlWs?.truncatedFrames, 1)
      assert.ok((capped.graphqlWs?.truncatedBytes ?? 0) > 0)
      assert.equal(capped.frames.length, 2)
      assert.ok(
        !types(lb.received).includes('subscribe'),
        'budget-exhausted frame never hits the wire',
      )

      const upgradesBefore = lb.upgrades.length
      const invalidPlan = (err: unknown): boolean =>
        err instanceof BrokerDenied &&
        /Invalid GraphQL-over-WebSocket subscription plan/.test(err.message)
      await assert.rejects(
        broker.probeWebsocket(
          {
            custody: { kind: 'grant' },
            origin,
            pathAndQuery: '/graphql',
            graphqlSubscription: { dialect: 'bogus' as 'graphql-ws', query: 'subscription { a }' },
          },
          labGrant(origin),
          AbortSignal.timeout(10_000),
        ),
        invalidPlan,
      )
      await assert.rejects(
        broker.probeWebsocket(
          {
            custody: { kind: 'grant' },
            origin,
            pathAndQuery: '/graphql',
            graphqlSubscription: { ...plan, query: '  ' },
          },
          labGrant(origin),
          AbortSignal.timeout(10_000),
        ),
        invalidPlan,
      )
      await assert.rejects(
        broker.probeWebsocket(
          {
            custody: { kind: 'grant' },
            origin: `http://127.0.0.1:${lb.port + 1}`,
            pathAndQuery: '/graphql',
            graphqlSubscription: plan,
          },
          labGrant(origin),
          AbortSignal.timeout(10_000),
        ),
        BrokerDenied,
      )
      assert.equal(lb.upgrades.length, upgradesBefore, 'denied plans never dial')
    })
  } finally {
    await lb.close()
  }
})

test('an event past the byte budget cuts the subscription and keeps the events already read', async () => {
  const run = async (padBytes: number) => {
    const lb = await startLoopback('graphql-transport-ws', (msg, send) => {
      if (msg.type === 'connection_init') send({ type: 'connection_ack' })
      if (msg.type === 'subscribe') {
        send({ id: '1', type: 'next', payload: { data: { n: 1 } } })
        send({ type: 'ping' })
      }
      // The pong proves the first event was read before the large one leaves the server.
      if (msg.type === 'pong') {
        send({ id: '1', type: 'next', payload: { data: { pad: 'x'.repeat(padBytes) } } })
        send({ id: '1', type: 'complete' })
      }
    })
    const origin = `http://127.0.0.1:${lb.port}`
    try {
      return await withLab(broker =>
        broker.probeWebsocket(
          {
            custody: { kind: 'grant' },
            origin,
            pathAndQuery: '/graphql',
            maxBytes: 2_048,
            graphqlSubscription: { dialect: 'graphql-ws', query: 'subscription { n }' },
          },
          labGrant(origin),
          AbortSignal.timeout(10_000),
        ),
      )
    } finally {
      await lb.close()
    }
  }
  const cut = await run(4_096)
  assert.deepEqual([cut.connected, cut.upgradeStatus, cut.error], [true, 101, null])
  assert.deepEqual(cut.graphqlWs?.end, { kind: 'cut', by: 'byte_budget' })
  assert.deepEqual([cut.graphqlWs?.acked, cut.graphqlWs?.nextCount], [true, 1])
  assert.ok((cut.graphqlWs?.truncatedBytes ?? 0) > 4_096)
  assert.equal(cut.graphqlWs?.truncatedFrames, 1)
  assert.equal(cut.graphqlWs?.truncatedBytes, cut.truncatedBytes)
  assert.equal(cut.captureTruncated, true)
  assert.deepEqual(types(cut.frames.map(f => JSON.parse(f.data) as unknown)), [
    'connection_init',
    'connection_ack',
    'subscribe',
    'next',
    'ping',
    'pong',
  ])

  // Clean twin: the same conversation with an event inside the budget reaches the server's own end.
  const whole = await run(512)
  assert.deepEqual(whole.graphqlWs?.end, { kind: 'server_complete' })
  assert.equal(whole.graphqlWs?.nextCount, 2)
  assert.deepEqual([whole.captureTruncated, whole.truncatedBytes], [false, 0])
})

test('a client-failed 101 keeps its reason; an HTTP refusal and a missing subprotocol are no error', async t => {
  const run = async (origin: string) =>
    withLab(broker =>
      broker.probeWebsocket(
        {
          custody: { kind: 'grant' },
          origin,
          pathAndQuery: '/graphql',
          graphqlSubscription: { dialect: 'graphql-ws', query: 'subscription { a }' },
        },
        labGrant(origin),
        AbortSignal.timeout(10_000),
      ),
    )
  for (const [selected, connected, why, error] of [
    ['acme.chat.v3', false, 'upgrade_rejected', /subprotocol nobody offered.*kovo\.ws `protocol`/],
    ['', true, 'subprotocol_rejected', null],
  ] as const) {
    const lb = await startLoopback(selected, () => {})
    try {
      const out = await run(`http://127.0.0.1:${lb.port}`)
      assert.deepEqual([out.connected, out.upgradeStatus], [connected, 101])
      assert.deepEqual(out.graphqlWs?.end, { kind: 'not_started', why })
      if (error === null) assert.equal(out.error, null)
      else assert.match(out.error ?? '', error)
      assert.equal(lb.received.length, 0, 'no subscription frame was sent')
    } finally {
      await lb.close()
    }
  }

  const refusing = await listenDisposable(t, (_req, res) => res.writeHead(426).end())
  refusing.server.on('upgrade', (_req, socket: Socket) => {
    socket.on('error', () => socket.destroy())
    socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
  })
  const out = await run(refusing.origin)
  assert.deepEqual([out.connected, out.upgradeStatus, out.error], [false, 403, null])
  assert.deepEqual(out.graphqlWs?.end, { kind: 'not_started', why: 'upgrade_rejected' })
})
