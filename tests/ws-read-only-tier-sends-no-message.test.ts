/**
 * A read-only run (Tier 1) opens a WebSocket of the live target and reads it, but sends it no message: the app decides
 * what a message does, and here one deletes a note. Real `RequestBroker` against a loopback app that Kovo cannot fork.
 * The same message still goes out at Tier 2, and at Tier 1 to a lab fork, which is the run's own copy.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import type {
  BrokerWebsocketRequest,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const RUN = 'run-read-only-ws'
const DELETE_NOTE = '{"type":"deleteNote","id":"n1"}'

/** The payload of the one short masked client data frame in `data` (`null`: a control frame). */
function clientPayload(data: Buffer): string | null {
  if (data.length < 6 || (data[0]! & 0x0f) > 2) return null
  const mask = data.subarray(2, 6)
  const payload = data.subarray(6, 6 + (data[1]! & 0x7f))
  return Buffer.from(payload.map((byte, i) => byte ^ mask[i % 4]!)).toString()
}

/** A notes app that greets each socket, and deletes the note a client message names. */
async function startNotesApp(t: TestContext) {
  const notes = new Set(['n1', 'n2'])
  const state = { upgrades: 0 }
  const server = createServer((_req, res) => void res.writeHead(404).end())
  server.on('upgrade', (req, socket: Socket) => {
    state.upgrades += 1
    socket.on('error', () => socket.destroy())
    const key = `${String(req.headers['sec-websocket-key'])}${WS_GUID}`
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${createHash('sha1').update(key).digest('base64')}\r\n\r\n`,
    )
    socket.write(Buffer.concat([Buffer.from([0x81, 5]), Buffer.from('hello')]))
    socket.on('data', data => {
      const text = clientPayload(data as Buffer)
      if (text === null) return
      const message = JSON.parse(text) as { type: string; id: string }
      if (message.type === 'deleteNote') notes.delete(message.id)
      socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
    })
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  return { origin, notes, state }
}

function brokerFor(t: TestContext, origin: string): RequestBroker {
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  t.after(() => broker.closeTransport())
  broker.bindRunEgressSeal(RUN, {
    ...{ authority: 'run_session', approvedOrigins: [origin], sharedPersonas: new Set() },
    forkability: refusedAtS0('engine_unforkable'),
  })
  return broker
}

function probe(
  broker: RequestBroker,
  target: { readonly origin: string; readonly forkOrigin: string | null },
  tier: 1 | 2 | undefined,
  plan: Pick<BrokerWebsocketRequest, 'sendMessages' | 'graphqlSubscription'>,
) {
  const { origin, forkOrigin } = target
  const grant: Grant = {
    ...{ origin, allowLocalLab: true, maxRpsPerOrigin: 50 },
    ...(tier === undefined ? {} : { tier }),
    canRead: o => o === origin,
    audit: () => {},
  }
  const forkDial =
    forkOrigin === null
      ? null
      : {
          ...{ forkId: 'fork-1', loopbackOrigin: forkOrigin, canonicalOrigin: origin },
          ...{ s0Epoch: null, templateId: null },
        }
  return broker.probeWebsocket(
    {
      ...{ origin, pathAndQuery: '/socket', timeoutMs: 1_000, ...plan },
      custody: {
        ...{ kind: 'run', runId: RUN, assignmentId: 'w1', roundId: 'r1:1', lane: null },
        ...{ allowSessionDestructive: false, forkDial },
      },
    },
    grant,
    AbortSignal.timeout(5_000),
  )
}

const refusedByTier = (error: unknown): boolean =>
  error instanceof BrokerDenied && /WebSocket message to the live target/.test(error.message)

test('Tier 1 sends the live target no message, in any form, and dials nothing for one', async t => {
  const app = await startNotesApp(t)
  const broker = brokerFor(t, app.origin)
  const live = { origin: app.origin, forkOrigin: null }
  const binaryBase64 = Buffer.from(DELETE_NOTE).toString('base64')
  await assert.rejects(probe(broker, live, 1, { sendMessages: [DELETE_NOTE] }), refusedByTier)
  await assert.rejects(probe(broker, live, 1, { sendMessages: [{ binaryBase64 }] }), refusedByTier)
  await assert.rejects(
    probe(broker, live, undefined, { sendMessages: [DELETE_NOTE] }),
    refusedByTier,
    'a grant that names no tier is read-only',
  )
  await assert.rejects(
    probe(broker, live, 1, {
      graphqlSubscription: { dialect: 'graphql-ws', query: 'subscription { noteAdded }' },
    }),
    refusedByTier,
  )
  assert.deepEqual([...app.notes], ['n1', 'n2'])
  assert.equal(app.state.upgrades, 0)
})

test('Tier 1 still opens the live socket and reads what the app sends', async t => {
  const app = await startNotesApp(t)
  const broker = brokerFor(t, app.origin)
  const read = await probe(broker, { origin: app.origin, forkOrigin: null }, 1, {})
  assert.equal(read.connected, true)
  assert.deepEqual(
    read.frames.map(f => [f.direction, f.data]),
    [['received', 'hello']],
  )
})

test('Tier 2 sends the message to the live target', async t => {
  const app = await startNotesApp(t)
  const broker = brokerFor(t, app.origin)
  const live = { origin: app.origin, forkOrigin: null }
  const sent = await probe(broker, live, 2, { sendMessages: [DELETE_NOTE] })
  assert.equal(sent.sentFrames, 1)
  assert.deepEqual([...app.notes], ['n2'])
})

test('Tier 1 sends the message to a lab fork, and the live target keeps its data', async t => {
  const app = await startNotesApp(t)
  const fork = await startNotesApp(t)
  const broker = brokerFor(t, app.origin)
  const forked = { origin: app.origin, forkOrigin: fork.origin }
  const sent = await probe(broker, forked, 1, { sendMessages: [DELETE_NOTE] })
  assert.equal(sent.sentFrames, 1)
  assert.deepEqual([...fork.notes], ['n2'])
  assert.deepEqual([...app.notes], ['n1', 'n2'])
  assert.equal(app.state.upgrades, 0)
})
