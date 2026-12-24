/**
 * C107 W1 verify-ws: the GraphQL-over-WS conversation (`ws-broker.ts` `runGraphqlWsExchange`) rides the broker's one
 * live `BrokerWsSession` like the raw probe. The upgrade's quiesce hop is released once the `101` settles, every
 * client frame (init, subscribe, pong, complete) enters the origin mutation gate before its bytes leave and holds it
 * until close, and every sent / received frame reaches the live Plane-1 timeline in wire order.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { runGraphqlWsExchange } from '../src/server/boundary/transport/ws-broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const TEST_OPTS = { timeout: 5_000 }

const serverText = (text: string): Buffer => {
  const payload = Buffer.from(text)
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}

/** Unmask every small (< 126 byte) client text frame in one chunk. */
function clientTexts(chunk: Buffer): string[] {
  const out: string[] = []
  for (let at = 0; at + 6 <= chunk.length;) {
    const len = chunk[at + 1]! & 0x7f
    const mask = chunk.subarray(at + 2, at + 6)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = chunk[at + 6 + i]! ^ mask[i % 4]!
    if ((chunk[at]! & 0x0f) === 0x1) out.push(data.toString('utf8'))
    at += 6 + len
  }
  return out
}

/** graphql-transport-ws loopback: ack, a server ping, then one `next` per subscribe. */
async function startGraphqlServer(t: TestContext): Promise<URL> {
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + WS_GUID)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n`,
    )
    socket.on('data', (chunk: Buffer) => {
      for (const text of clientTexts(chunk)) {
        const msg = JSON.parse(text) as { type: string; id?: string }
        if (msg.type === 'connection_init') {
          socket.write(serverText('{"type":"connection_ack"}'))
          socket.write(serverText('{"type":"ping"}'))
        }
        if (msg.type === 'subscribe')
          socket.write(serverText(`{"id":"${msg.id}","type":"next","payload":{"data":{"n":1}}}`))
      }
    })
  })
  t.after(() => server.closeAllConnections())
  const handle = await listenDisposable(t, server)
  return new URL(`${handle.origin}/graphql`)
}

test(
  'every graphql-ws client frame enters the live origin gate and lands on the Plane-1 timeline',
  TEST_OPTS,
  async t => {
    const url = await startGraphqlServer(t)
    const hooks = recordingWsLiveHooks()
    const result = await runGraphqlWsExchange(
      url,
      LOOPBACK,
      {
        logicalHost: null,
        headers: {},
        sendMessages: [],
        maxFrames: 20,
        maxBytes: 64 * 1024,
        timeoutMs: 2_000,
        rejectUnauthorized: true,
        egress: { proxy: null, mtls: null },
        live: hooks.live,
      },
      { dialect: 'graphql-ws', query: 'subscription { n }', untilFirstNext: true },
      AbortSignal.timeout(4_000),
    )
    assert.equal(result.graphqlWs?.outcome, 'completed', JSON.stringify(result.graphqlWs))
    assert.equal(result.graphqlWs?.nextCount, 1)
    const sent = result.frames.filter(f => f.direction === 'sent')
    // init, pong, subscribe, complete: each one gated, each window released at close (none leaks).
    assert.equal(sent.length, 4, JSON.stringify(result.frames.map(f => f.direction)))
    assert.deepEqual(hooks.counts, {
      upgradeReleases: 1,
      upgrades: 1,
      frameEntries: sent.length,
      frameReleases: sent.length,
    })
    // The live timeline saw exactly the returned Plane-1 frames, in wire order.
    assert.deepEqual(hooks.frames, [...result.frames])
  },
)
