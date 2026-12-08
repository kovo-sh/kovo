/**
 * Hermetic loopback tests for the GraphQL-over-WebSocket subscription conversation on the single brokered
 * WebSocket path (`RequestBroker.probeWebsocket` + `graphqlSubscription` -> `ws` Transport ->
 * `runGraphqlWsExchange`) and its Phase-0 production caller:
 *   1. `graphql-ws` init -> ack -> subscribe -> ping/pong -> next -> complete with vault persona headers,
 *      same-origin Origin, forced dialect subprotocol, and redaction of every recorded frame;
 *   2. `subscriptions-transport-ws` (legacy dialect) keepalive + data + complete + terminate;
 *   3. `untilFirstNext` client `complete` and wire-deadline `timeout` with zero leaked sockets;
 *   4. fail-closed frame budget (truncation counted) and fail-closed admission (bad plan, out of scope);
 *   5. Phase-0 subscription root -> brokered handshake -> recorded `WS` endpoint (+ dialect fallback).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders, Server } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  Phase0OriginCtx,
  Phase0RunCtx,
} from '../src/server/discovery/providers/phase0/context.ts'
import {
  graphqlSubscriptionProbeQuery,
  phase0GraphqlSubscriptionTransport,
} from '../src/server/discovery/providers/phase0/stages/origin-graphql-ws.ts'
import { parseGraphqlIntrospection } from '../src/server/probes/graphql.ts'
import { withEnv } from './helpers/with-env.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BEARER = 'tok-bearer-7f3a9c1e5d'
const COOKIE_SID = 'sid-cookie-2b8e4f6a1c'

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
      outcome: 'completed',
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
    assert.equal(result.graphqlWs?.outcome, 'completed')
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
    // `silent` subscriptions are never answered: only the deadline ends them.
  })
  const origin = `http://127.0.0.1:${lb.port}`
  try {
    await withLab(async broker => {
      const first = await broker.probeWebsocket(
        {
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
      assert.equal(first.graphqlWs?.outcome, 'completed')
      assert.equal(first.graphqlWs?.nextCount, 1)
      await waitFor(() => types(lb.received).includes('complete'))

      const silent = await broker.probeWebsocket(
        {
          origin,
          pathAndQuery: '/graphql',
          timeoutMs: 600,
          graphqlSubscription: { dialect: 'graphql-ws', query: 'subscription { silent }' },
        },
        labGrant(origin),
        AbortSignal.timeout(10_000),
      )
      assert.equal(silent.graphqlWs?.outcome, 'timeout')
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
        { origin, pathAndQuery: '/graphql', maxFrames: 1, graphqlSubscription: plan },
        labGrant(origin),
        AbortSignal.timeout(10_000),
      )
      assert.equal(capped.graphqlWs?.outcome, 'frame_budget_exhausted')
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
          { origin, pathAndQuery: '/graphql', graphqlSubscription: { ...plan, query: '  ' } },
          labGrant(origin),
          AbortSignal.timeout(10_000),
        ),
        invalidPlan,
      )
      await assert.rejects(
        broker.probeWebsocket(
          {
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

const INTROSPECTION = {
  queryType: { name: 'Query' },
  mutationType: null,
  subscriptionType: { name: 'Subscription' },
  types: [
    {
      name: 'Query',
      kind: 'OBJECT',
      fields: [{ name: 'me', args: [], type: { kind: 'SCALAR', name: 'String' } }],
    },
    {
      name: 'Subscription',
      kind: 'OBJECT',
      fields: [
        {
          name: 'byId',
          args: [
            {
              name: 'id',
              type: { kind: 'NON_NULL', name: null, ofType: { kind: 'SCALAR', name: 'ID' } },
            },
          ],
          type: { kind: 'OBJECT', name: 'Event' },
        },
        {
          name: 'onEvent',
          args: [{ name: 'since', type: { kind: 'SCALAR', name: 'Int' } }],
          type: { kind: 'NON_NULL', name: null, ofType: { kind: 'OBJECT', name: 'Event' } },
        },
      ],
    },
    {
      name: 'Event',
      kind: 'OBJECT',
      fields: [{ name: 'n', args: [], type: { kind: 'SCALAR', name: 'Int' } }],
    },
  ],
}

test('Phase-0 subscription root drives a brokered handshake and records the WS endpoint (dialect fallback)', async () => {
  const schema = parseGraphqlIntrospection(INTROSPECTION)
  const query = graphqlSubscriptionProbeQuery(INTROSPECTION, schema)
  assert.equal(
    query,
    'subscription { onEvent { __typename } }',
    'first argument-free field, object selection',
  )
  assert.equal(
    graphqlSubscriptionProbeQuery({ ...INTROSPECTION, subscriptionType: null }, schema),
    null,
  )

  // Legacy-only server: the `graphql-transport-ws` offer gets no subprotocol back, so Phase-0 falls back.
  const lb = await startLoopback(
    offer => (offer === 'graphql-ws' ? 'graphql-ws' : ''),
    (msg, send) => {
      if (msg.type === 'connection_init') send({ type: 'connection_ack' })
      if (msg.type === 'start')
        send({ id: msg.id, type: 'data', payload: { data: { onEvent: { __typename: 'Event' } } } })
    },
  )
  const origin = `http://127.0.0.1:${lb.port}`
  try {
    const recorded: unknown[][] = []
    const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
    const run = {
      signal: AbortSignal.timeout(10_000),
      grant: labGrant(origin),
      perOriginCap: 10,
      prepassCeiling: 10,
      requestTimeoutMs: 5_000,
      runId: 'run-ws-p0',
      requestsUsed: 0,
      prepassBlocked: 0,
      stoppedReason: null,
      storage: {
        event: (_runId: string, kind: string, _msg: string, detail: Record<string, unknown>) => {
          events.push({ kind, detail })
        },
      },
    }
    const oc = {
      origin,
      originHalted: false,
      originUsed: 0,
      recordEndpoint: (...args: unknown[]) => {
        recorded.push(args)
        return { id: 'ep-ws-1' }
      },
    }
    const result = await withLab(async broker => {
      const ctx = { ...run, broker } as unknown as Phase0RunCtx
      return phase0GraphqlSubscriptionTransport(
        ctx,
        oc as unknown as Phase0OriginCtx,
        '/graphql',
        query!,
      )
    })
    assert.equal(result?.graphqlWs?.dialect, 'subscriptions-transport-ws')
    assert.equal(result?.graphqlWs?.nextCount, 1)
    assert.equal(oc.originUsed, 2, 'each dialect attempt is charged to the origin budget')
    assert.deepEqual(recorded, [
      [
        'WS',
        '/graphql',
        'graphql',
        { framework: 'subscriptions-transport-ws', riskScore: 85, authRequirement: 'none' },
      ],
    ])
    assert.deepEqual(
      events.map(e => [e.kind, e.detail.dialect, e.detail.outcome]),
      [['phase0.graphql_ws_transport', 'subscriptions-transport-ws', 'completed']],
    )
  } finally {
    await lb.close()
  }
})
