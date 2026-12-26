/**
 * The broker's live full-duplex WS session (`broker-ws-session.ts`): the upgrade's quiesce hop is released once the
 * `101` settles, each client frame holds its own mutation window until the first reply echoing its host-minted
 * correlation nonce (or close), and every frame reaches the live wire timeline in wire order.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import { BrokerWsSession } from '../src/server/boundary/transport/broker-ws-session.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const TEST_OPTS = { timeout: 5_000 }

function serverText(payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}

/** Unmask one small client text frame (< 126 bytes). */
function clientText(chunk: Buffer): string {
  const len = chunk[1]! & 0x7f
  const mask = chunk.subarray(2, 6)
  const out = Buffer.alloc(len)
  for (let i = 0; i < len; i += 1) out[i] = chunk[6 + i]! ^ mask[i % 4]!
  return out.toString('utf8')
}

/** Loopback WS server answering each client text frame with `reply(text)` (null = silent). */
async function startServer(t: TestContext, reply: (text: string) => string | null): Promise<URL> {
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + WS_GUID)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    socket.on('data', (chunk: Buffer) => {
      if ((chunk[0]! & 0x0f) !== 0x1) return
      const answer = reply(clientText(chunk))
      if (answer !== null) socket.write(serverText(Buffer.from(answer)))
    })
  })
  t.after(() => server.closeAllConnections())
  const handle = await listenDisposable(t, server)
  return new URL(`${handle.origin}/socket`)
}

async function openSession(t: TestContext, reply: (text: string) => string | null) {
  const url = await startServer(t, reply)
  const hooks = recordingWsLiveHooks()
  const session = await BrokerWsSession.open(url, LOOPBACK, {
    session: {
      logicalHost: null,
      egress: { proxy: null, mtls: null },
      maxBufferedBytes: 64 * 1024,
      timeoutMs: 2_000,
      signal: AbortSignal.timeout(4_000),
    },
    maxLoggedFrames: 20,
    live: hooks.live,
  })
  t.after(() => session.close())
  return { session, hooks }
}

const text = (data: string) => ({ opcode: 'text' as const, data: Buffer.from(data) })

test('the upgrade hop is released after the 101, before any frame', TEST_OPTS, async t => {
  const { session, hooks } = await openSession(t, () => null)
  assert.equal(session.handshake.verdict.kind, 'accepted')
  assert.deepEqual(hooks.counts, {
    upgradeReleases: 1,
    frameEntries: 0,
    frameReleases: 0,
    upgrades: 1,
  })
})

test(
  'a nonce-correlated frame window closes at the echoing reply; until_close only at close',
  TEST_OPTS,
  async t => {
    // The server echoes the frame body back: the nonce-carrying frame's reply settles its window.
    const { session, hooks } = await openSession(t, body => `re:${body}`)
    assert.equal((await session.send(text('plain'), { kind: 'until_close' })).kind, 'sent')
    assert.equal((await session.recv(1_000)).kind, 'message')
    assert.equal(hooks.counts.frameReleases, 0, 'an uncorrelated frame keeps the origin quiesced')

    const nonce = session.mintCorrelationNonce()
    assert.equal(
      (await session.send(text(`op ${nonce}`), { kind: 'nonce_echo', nonce })).kind,
      'sent',
    )
    assert.equal(hooks.counts.frameReleases, 0, 'the window is open across the send')
    const reply = await session.recv(1_000)
    assert.equal(reply.kind, 'message')
    assert.equal(hooks.counts.frameReleases, 1, 'the echoing reply settles exactly its own window')
    // The reply was on the timeline before the window released: [sendTick, replyTick] in host order.
    assert.deepEqual(
      hooks.frames.map(f => `${f.seq}:${f.direction}`),
      ['0:sent', '1:received', '2:sent', '3:received'],
    )

    session.close()
    assert.equal(hooks.counts.frameReleases, 2, 'close releases the uncorrelated window')
    session.close()
    assert.equal(hooks.counts.frameReleases, 2, 'close is idempotent')
  },
)

test(
  'a reply that does not echo the nonce leaves the window open (clean twin)',
  TEST_OPTS,
  async t => {
    const { session, hooks } = await openSession(t, () => 'unrelated')
    const nonce = session.mintCorrelationNonce()
    await session.send(text(`op ${nonce}`), { kind: 'nonce_echo', nonce })
    assert.equal((await session.recv(1_000)).kind, 'message')
    assert.equal(hooks.counts.frameReleases, 0)
  },
)

test(
  'a nonce the frame does not carry is refused before the gate or the wire',
  TEST_OPTS,
  async t => {
    const { session, hooks } = await openSession(t, () => null)
    const nonce = session.mintCorrelationNonce()
    await assert.rejects(
      session.send(text('no nonce here'), { kind: 'nonce_echo', nonce }),
      /correlation nonce is not carried/,
    )
    assert.equal(hooks.counts.frameEntries, 0)
    assert.equal(hooks.frames.length, 0)
  },
)
