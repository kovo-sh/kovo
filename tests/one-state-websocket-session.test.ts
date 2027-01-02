/**
 * What a `WebSocketSession` reports when two events meet: a close frame, a socket error, a frame violation, the
 * client's own close, and a message still being put together. Each case plays both events over a loopback socket.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setImmediate as turn } from 'node:timers/promises'

import { WebSocketSession } from '../src/server/boundary/transport/transport.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { assertFailure, failureOf, valueOf } from './helpers/result-arms.ts'

const TEST_OPTS = { timeout: 5_000 }
const BUDGET = 1024
const CONTINUATION = 0x0
const TEXT = 0x1
const OUT_OF_SEQUENCE = /continuation frame out of sequence/

/** A short unmasked server frame. */
const frame = (opcode: number, payload: string | Buffer, fin = true): Buffer =>
  Buffer.concat([
    Buffer.from([(fin ? 0x80 : 0) | opcode, payload.length]),
    Buffer.from(payload as string),
  ])
const closeFrame = (code: number, reason: string): Buffer =>
  frame(0x8, Buffer.concat([Buffer.from([code >> 8, code & 0xff]), Buffer.from(reason)]))
/** The header of a text frame that declares more bytes than the session may hold. */
const overBudget = Buffer.from([0x81, 126, 0x08, 0x00])

/** An accepted session and the server's end of its socket. */
async function open(t: TestContext): Promise<{ session: WebSocketSession; peer: Socket }> {
  const upgraded = Promise.withResolvers<Socket>()
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    t.after(() => socket.destroy())
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    upgraded.resolve(socket)
  })
  t.after(() => server.closeAllConnections())
  const handle = await listenDisposable(t, server)
  const session = await WebSocketSession.connect(
    new URL(`${handle.origin}/socket`),
    { address: '127.0.0.1', family: 4 },
    { egress: { proxy: null, mtls: null }, maxBufferedBytes: BUDGET, timeoutMs: 2_000 },
  )
  t.after(() => session.close())
  assert.equal(session.handshake.verdict.kind, 'accepted')
  return { session, peer: await upgraded.promise }
}

/** Let the event loop turn until `done` holds; the test's own timeout ends a wait that never does. */
async function until(done: () => boolean, t: TestContext): Promise<void> {
  while (!done()) {
    t.signal.throwIfAborted()
    await turn()
  }
}

/** Write `frames` in one chunk behind a marker message, and read that marker: the rest is then received, unread. */
async function deliver(session: WebSocketSession, peer: Socket, ...frames: Buffer[]) {
  peer.write(Buffer.concat([frame(TEXT, 'marker'), ...frames]))
  assert.equal(valueOf(await session.nextMessage(2_000))?.text, 'marker')
}

const codeOf = (err: Error | undefined): unknown => (err as NodeJS.ErrnoException | undefined)?.code

test(
  'a close frame, then a reset: both are reported and the read ends without an error',
  TEST_OPTS,
  async t => {
    const { session, peer } = await open(t)
    await deliver(session, peer, closeFrame(4001, 'bye'))
    assert.equal(session.isOpen, false)
    assert.equal(session.socketError, undefined)
    peer.resetAndDestroy()
    await until(() => session.socketError !== undefined, t)
    assert.equal(codeOf(session.socketError), 'ECONNRESET')
    assert.deepEqual(session.closeInfo, { code: 4001, reason: 'bye' })
    assert.equal(valueOf(await session.nextMessage(50)), null)
  },
)

test('a reset wakes the waiting read, which ends without an error', TEST_OPTS, async t => {
  const { session, peer } = await open(t)
  const read = session.nextMessage(4_000)
  peer.resetAndDestroy()
  assert.equal(valueOf(await read), null)
  assert.equal(codeOf(session.socketError), 'ECONNRESET')
  assert.deepEqual(session.closeInfo, { code: null, reason: null })
})

test(
  'a close frame, then a frame over the budget: the read rejects and the close frame stays',
  TEST_OPTS,
  async t => {
    const { session, peer } = await open(t)
    await deliver(session, peer, frame(TEXT, 'unread'), closeFrame(4002, 'done'))
    assert.equal(session.undeliveredBytes, 0)
    peer.write(overBudget)
    await until(() => session.undeliveredBytes > 0, t)
    assert.equal(session.undeliveredBytes, 'unread'.length + 0x0800)
    assert.deepEqual(session.closeInfo, { code: 4002, reason: 'done' })
    assert.equal(session.socketError, undefined)
    assert.equal(failureOf(await session.nextMessage(50)).kind, 'byte_budget')
  },
)

test(
  'a message in the chunk of a close frame reaches only a read that was waiting',
  TEST_OPTS,
  async t => {
    const waiting = await open(t)
    const read = waiting.session.nextMessage(4_000)
    waiting.peer.write(Buffer.concat([closeFrame(4003, 'first'), frame(TEXT, 'late')]))
    assert.equal(valueOf(await read)?.text, 'late')

    const idle = await open(t)
    idle.peer.write(Buffer.concat([closeFrame(4003, 'first'), frame(TEXT, 'late')]))
    await until(() => !idle.session.isOpen, t)
    assert.equal(valueOf(await idle.session.nextMessage(50)), null)
    // Later bytes are still read, and a second close frame replaces the first.
    idle.peer.write(closeFrame(4004, 'second'))
    await until(() => idle.session.closeInfo.code === 4004, t)
    assert.deepEqual(idle.session.closeInfo, { code: 4004, reason: 'second' })
    assert.equal(valueOf(await idle.session.nextMessage(50))?.text, 'late')
    assert.equal(valueOf(await idle.session.nextMessage(50)), null)
  },
)

test('a reset, then a violation read from the queue: both are reported', TEST_OPTS, async t => {
  const { session, peer } = await open(t)
  await deliver(session, peer, frame(CONTINUATION, 'orphan'))
  peer.resetAndDestroy()
  await until(() => session.socketError !== undefined, t)
  assertFailure(await session.nextMessage(50), 'frame_protocol', OUT_OF_SEQUENCE)
  assert.equal(codeOf(session.socketError), 'ECONNRESET')
  assertFailure(await session.nextFrame(50), 'frame_protocol', OUT_OF_SEQUENCE)
})

test(
  'a violation, then a socket error: both are reported and the violation stays the failure',
  TEST_OPTS,
  async t => {
    const { session, peer } = await open(t)
    peer.pause()
    // Unread by the server, so the client's half stays open after the server ended its own.
    await session.sendBinary(Buffer.alloc(32 * 1024 * 1024))
    await deliver(session, peer, frame(CONTINUATION, 'orphan'))
    peer.end()
    // A write behind the server's end destroys the socket at once and emits its error only after this turn's promises.
    while (session.isOpen) {
      t.signal.throwIfAborted()
      await turn()
      await session.sendText('x')
    }
    const failed = failureOf(await session.nextMessage(50))
    assert.equal(session.socketError, undefined, 'the violation came first')
    await until(() => session.socketError !== undefined, t)
    assert.equal(codeOf(session.socketError), 'EPIPE')
    assert.equal(failed.kind, 'frame_protocol')
    assert.match(failed.message, OUT_OF_SEQUENCE)
    assert.equal(failureOf(await session.nextFrame(50)), failed)
  },
)

test(
  "the client's own close: received messages stay readable, and a violation among them still fails",
  TEST_OPTS,
  async t => {
    const { session, peer } = await open(t)
    await deliver(session, peer, frame(TEXT, 'kept'), frame(CONTINUATION, 'orphan'))
    session.close()
    assert.equal(session.isOpen, false)
    assert.equal(valueOf(await session.nextMessage(50))?.text, 'kept')
    assertFailure(await session.nextMessage(50), 'frame_protocol', OUT_OF_SEQUENCE)
    assert.deepEqual(session.closeInfo, { code: null, reason: null })
    assert.equal(session.socketError, undefined)
    await assert.rejects(session.sendText('x'), /session is closed/)
  },
)

test("the client's own close ends a waiting read", TEST_OPTS, async t => {
  const { session } = await open(t)
  const read = session.nextMessage(4_000)
  session.close()
  assert.equal(valueOf(await read), null)
  assert.equal(session.socketError, undefined)
})

test(
  'a read that times out inside a message leaves its fragments to the next read',
  TEST_OPTS,
  async t => {
    const { session, peer } = await open(t)
    await deliver(session, peer, frame(0x2, 'one-', false))
    assert.equal(valueOf(await session.nextMessage(20)), null)
    peer.write(Buffer.concat([frame(CONTINUATION, 'two'), closeFrame(1000, '')]))
    await until(() => !session.isOpen, t)
    const message = valueOf(await session.nextMessage(50))
    assert.deepEqual([message?.opcode, message?.text], ['binary', 'one-two'])
    assert.equal(valueOf(await session.nextMessage(50)), null)
  },
)

test('fragments count against the budget until their message is whole', TEST_OPTS, async t => {
  const { session, peer } = await open(t)
  const part = 'p'.repeat(100)
  const parts = (count: number, last: boolean): Buffer[] =>
    Array.from({ length: count }, (_, i) => frame(CONTINUATION, part, last && i === count - 1))
  // Two messages of 1,000 bytes: the second fits only because the first one's bytes were given back.
  for (let round = 0; round < 2; round += 1) {
    await deliver(session, peer, frame(TEXT, part, false), ...parts(4, false))
    assert.equal(valueOf(await session.nextMessage(20)), null)
    peer.write(Buffer.concat(parts(5, true)))
    assert.equal(valueOf(await session.nextMessage(2_000))?.text, part.repeat(10))
  }
  // Ten fragments held by a read that ended, then one more: over the budget.
  await deliver(session, peer, frame(TEXT, part, false), ...parts(8, false))
  assert.equal(valueOf(await session.nextMessage(20)), null)
  peer.write(Buffer.concat(parts(2, false)))
  await until(() => session.undeliveredBytes > 0, t)
  assert.equal(session.undeliveredBytes, 1_100)
  assert.equal(failureOf(await session.nextMessage(50)).kind, 'byte_budget')
})

test(
  'a new message inside an open one fails the session once, and what was received stays readable',
  TEST_OPTS,
  async t => {
    const { session, peer } = await open(t)
    await deliver(
      session,
      peer,
      ...[frame(TEXT, 'one-', false), frame(TEXT, 'intruder'), frame(CONTINUATION, 'two')],
      frame(CONTINUATION, 'orphan'),
    )
    const failed = failureOf(await session.nextMessage(50))
    assert.equal(failed.kind, 'frame_protocol')
    assert.match(failed.message, OUT_OF_SEQUENCE)
    assert.equal(session.isOpen, false)
    assert.equal(valueOf(await session.nextMessage(50))?.text, 'one-two')
    // The second violation reports the first one's error.
    assert.equal(failureOf(await session.nextMessage(50)), failed)
    assert.equal(failureOf(await session.nextMessage(50)), failed)
  },
)
