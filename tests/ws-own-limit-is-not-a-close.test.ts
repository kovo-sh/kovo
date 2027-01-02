/**
 * A conversation whose socket ended before a client frame could leave says why it ended: our own byte limit is never
 * reported as a close of the app, and a socket that opened is never reported as one that nobody answered.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { defaultWsTransport } from '../src/server/boundary/transport/broker-ws.ts'
import type { WsLiveHooks } from '../src/server/boundary/transport/broker-ws-session.ts'
import { runGraphqlWsExchange } from '../src/server/boundary/transport/ws-broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'

const TEST_OPTS = { timeout: 5_000 }
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const BUDGET = 1024
const SUBPROTOCOL = 'graphql-transport-ws'
/** The header of a text frame that declares 2,048 bytes: more than the session may hold. */
const OVER_BUDGET = Buffer.from([0x81, 126, 0x08, 0x00])
/** A close frame with status 4401. */
const CLOSE_4401 = Buffer.from([0x88, 0x02, 0x11, 0x31])

/** A server that answers the upgrade and sends `first` in the same chunk; `peer` is its end of the socket. */
async function serve(t: TestContext, first: Buffer, subprotocol: string | null) {
  const upgraded = Promise.withResolvers<Socket>()
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    socket.on('end', () => socket.end())
    t.after(() => socket.destroy())
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    const head = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      ...(subprotocol === null ? [] : [`Sec-WebSocket-Protocol: ${subprotocol}`]),
    ]
    socket.write(Buffer.concat([Buffer.from(`${head.join('\r\n')}\r\n\r\n`), first]))
    upgraded.resolve(socket)
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  return { url: new URL(`${origin}/socket`), peer: upgraded.promise }
}

const optionsOf = (live: WsLiveHooks) => ({
  ...{ logicalHost: null, headers: {}, rejectUnauthorized: true, live },
  ...{ sendMessages: ['hello'], maxFrames: 5, maxBytes: BUDGET, timeoutMs: 2_000 },
  egress: { proxy: null, mtls: null },
})

for (const [name, first, error, released] of [
  ['our own byte limit', OVER_BUDGET, /^WebSocket byte budget exhausted \(2048 buffered/, 2048],
  ['a close of the app', CLOSE_4401, /^WebSocket session is closed$/, 0],
] as const)
  test(`a raw script that could not send names ${name}`, TEST_OPTS, async t => {
    const { url } = await serve(t, first, null)
    const { live, counts } = recordingWsLiveHooks()
    const { signal } = new AbortController()
    const result = await defaultWsTransport(url, LOOPBACK, signal, optionsOf(live))
    assert.equal(result.connected, true)
    assert.match(result.error ?? '', error)
    assert.equal(result.truncatedBytes, released)
    assert.equal(result.closeCode, released > 0 ? null : 4401)
    assert.deepEqual(result.frames, [])
    assert.equal(counts.frameReleases, counts.frameEntries)
  })

for (const [name, bytes, end, closeCode] of [
  ['our own byte limit', OVER_BUDGET, { kind: 'cut', by: 'byte_budget' }, null],
  ['the app', CLOSE_4401, { kind: 'socket_closed' }, 4401],
] as const)
  test(
    `a GraphQL socket that ${name} ended while the first frame waited is a settled conversation`,
    TEST_OPTS,
    async t => {
      const { url, peer } = await serve(t, Buffer.alloc(0), SUBPROTOCOL)
      const { live, counts } = recordingWsLiveHooks()
      const gate: WsLiveHooks['gate'] = {
        ...live.gate,
        enterFrame: async (...args) => {
          const socket = await peer
          const closed = once(socket, 'close')
          socket.resume()
          if (closeCode === null) socket.write(bytes)
          else socket.end(bytes)
          await closed
          return live.gate.enterFrame(...args)
        },
      }
      const result = await runGraphqlWsExchange(
        ...([url, LOOPBACK, optionsOf({ ...live, gate })] as const),
        { dialect: 'graphql-ws', query: 'subscription { n }' },
        AbortSignal.timeout(4_000),
      )
      assert.equal(result.connected, true)
      assert.equal(result.upgradeStatus, 101)
      assert.deepEqual(result.graphqlWs?.end, end)
      assert.equal(result.closeCode, closeCode)
      assert.deepEqual(result.frames, [])
      assert.equal(counts.frameEntries, 1)
      assert.equal(counts.frameReleases, 1)
    },
  )
