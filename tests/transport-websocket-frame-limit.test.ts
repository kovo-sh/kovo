/**
 * WebSocketSession frame-parse failure containment: a target that declares an oversized 64-bit
 * frame length must fail the session cleanly (structured rejection, socket destroyed) instead of
 * throwing out of the socket 'data' listener as an `uncaughtException` on every chunk.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:net'
import type { AddressInfo, Server, Socket } from 'node:net'
import { afterEach, beforeEach, describe, test } from 'node:test'

import { WebSocketSession } from '../src/server/boundary/transport/transport.ts'
import { assertFailure, valueOf } from './helpers/result-arms.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const FRAME_LIMIT = /exceeds the session cap/

/** 10-byte header: FIN+binary, 127 => 64-bit length of 16 MiB (above the 8 MiB session cap). */
function oversizedHeader(): Buffer {
  const header = Buffer.alloc(10)
  header[0] = 0x82
  header[1] = 127
  header.writeBigUInt64BE(16n * 1024n * 1024n, 2)
  return header
}

function textFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}

type Scenario = {
  /** Bytes appended to the 101 response in the same write (exercises the connect() leftover path). */
  inline?: Buffer
  /** Writes sent after the handshake, each in its own chunk with a short gap. */
  after: Buffer[]
}

type Harness = { port: number; serverSocketClosed: Promise<void> }

const TEST_OPTS = { timeout: 5_000 }
const serverSockets = new Set<Socket>()

function startServer(scenario: Scenario): Promise<Harness & { server: Server }> {
  let markClosed!: () => void
  const serverSocketClosed = new Promise<void>(resolve => {
    markClosed = resolve
  })
  const server = createServer((socket: Socket) => {
    serverSockets.add(socket)
    socket.on('error', () => {})
    socket.once('close', () => markClosed())
    let head = ''
    socket.on('data', chunk => {
      if (head.includes('\r\n\r\n')) return
      head += chunk.toString('latin1')
      if (!head.includes('\r\n\r\n')) return
      const key = /sec-websocket-key:\s*(\S+)/i.exec(head)?.[1] ?? ''
      const accept = createHash('sha1')
        .update(key + WS_GUID)
        .digest('base64')
      const response = Buffer.from(
        `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        'latin1',
      )
      socket.write(scenario.inline ? Buffer.concat([response, scenario.inline]) : response)
      let index = 0
      const pump = (): void => {
        const next = scenario.after[index]
        index += 1
        if (!next || socket.destroyed) return
        socket.write(next)
        setTimeout(pump, 10)
      }
      setTimeout(pump, 10)
    })
  })
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, port: (server.address() as AddressInfo).port, serverSocketClosed })
    })
  })
}

describe('WebSocketSession oversized-frame containment', () => {
  const uncaught: unknown[] = []
  const onUncaught = (err: unknown): void => {
    uncaught.push(err)
  }
  let server: Server | undefined

  beforeEach(() => {
    uncaught.length = 0
    process.on('uncaughtException', onUncaught)
  })
  afterEach(async () => {
    process.off('uncaughtException', onUncaught)
    for (const socket of serverSockets) socket.destroy()
    serverSockets.clear()
    await new Promise<void>(resolve => (server ? server.close(() => resolve()) : resolve()))
    server = undefined
  })

  async function connect(scenario: Scenario): Promise<{ session: WebSocketSession } & Harness> {
    const started = await startServer(scenario)
    server = started.server
    const session = await WebSocketSession.connect(
      new URL(`http://127.0.0.1:${started.port}/socket`),
      { address: '127.0.0.1', family: 4 },
      { egress: { proxy: null, mtls: null }, maxBufferedBytes: 64 * 1024, timeoutMs: 2_000 },
    )
    assert.equal(session.handshake.verdict.kind, 'accepted')
    return { session, ...started }
  }

  test(
    'oversized header + follow-up chunks reject the receiver and destroy the socket',
    TEST_OPTS,
    async () => {
      const follow = Buffer.from('follow-up-bytes')
      const { session, serverSocketClosed } = await connect({
        after: [oversizedHeader(), follow, follow, oversizedHeader()],
      })
      assertFailure(await session.nextMessage(2_000), 'frame_protocol', FRAME_LIMIT)
      await serverSocketClosed
      assert.equal(session.isOpen, false)
      // Later receives keep rejecting with the same structured failure; nothing re-throws globally.
      assertFailure(await session.nextFrame(50), 'frame_protocol', FRAME_LIMIT)
      await new Promise(resolve => setTimeout(resolve, 60))
      assert.deepEqual(uncaught, [])
    },
  )

  test(
    'oversized header arriving with the handshake fails the session at connect',
    TEST_OPTS,
    async () => {
      const { session, serverSocketClosed } = await connect({
        inline: oversizedHeader(),
        after: [Buffer.from('trailing'), Buffer.from('trailing')],
      })
      assert.equal(session.isOpen, false)
      assertFailure(await session.nextMessage(500), 'frame_protocol', FRAME_LIMIT)
      await serverSocketClosed
      await new Promise(resolve => setTimeout(resolve, 60))
      assert.deepEqual(uncaught, [])
    },
  )

  test(
    'frames parsed before the violation are delivered, then the session rejects',
    TEST_OPTS,
    async () => {
      const { session, serverSocketClosed } = await connect({
        after: [Buffer.concat([textFrame('first'), oversizedHeader()]), Buffer.from('more')],
      })
      const first = valueOf(await session.nextMessage(2_000))
      assert.equal(first?.text, 'first')
      assertFailure(await session.nextMessage(2_000), 'frame_protocol', FRAME_LIMIT)
      await serverSocketClosed
      assert.deepEqual(uncaught, [])
    },
  )

  for (const [name, bytes, received, code] of [
    ['a close frame without a body', [0x88, 0x00], true, null],
    ['a close frame with status 1000', [0x88, 0x02, 0x03, 0xe8], true, 1000],
    ['a malformed close frame with a 1-byte body', [0x88, 0x01, 0x03], false, null],
  ] as const)
    test(`${name}: received is ${received}, code is ${code}`, TEST_OPTS, async () => {
      const { session } = await connect({ after: [Buffer.from(bytes)] })
      assert.equal(session.closeFrameReceived, false, 'nothing arrived yet')
      assert.equal(valueOf(await session.nextMessage(2_000)), null)
      assert.equal(session.isOpen, false)
      assert.equal(session.closeFrameReceived, received)
      assert.deepEqual(session.closeInfo, { code, reason: null })
    })

  test('a TCP hangup without a close frame: none was received', TEST_OPTS, async () => {
    const { session, serverSocketClosed } = await connect({ after: [textFrame('last')] })
    assert.equal(valueOf(await session.nextMessage(2_000))?.text, 'last')
    for (const socket of serverSockets) socket.destroy()
    await serverSocketClosed
    assert.equal(valueOf(await session.nextMessage(2_000)), null)
    assert.equal(session.isOpen, false)
    assert.equal(session.closeFrameReceived, false)
    assert.deepEqual(session.closeInfo, { code: null, reason: null })
  })
})
