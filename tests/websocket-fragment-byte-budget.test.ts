/**
 * WebSocket fragment byte budget: a target that opens a fragmented message (non-FIN text frame) and then
 * streams continuation frames without end must be cut off at the broker's `maxBytes` budget with a
 * structured `byte budget exhausted` outcome (reading stopped, socket closed) instead of buffering the
 * stream until the probe timeout. Clean twin: a fragmented message under the budget reassembles unchanged.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'

import { defaultWsTransport } from '../src/server/boundary/transport/broker-ws.ts'
import { WebSocketSession } from '../src/server/boundary/transport/transport.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'
import { failureOf } from './helpers/result-arms.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BUDGET = 64 * 1024
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const TEST_OPTS = { timeout: 5_000 }

/** Unmasked server frame; `opcode` 0x0 = continuation, 0x1 = text. */
function serverFrame(opcode: number, fin: boolean, payload: Buffer): Buffer {
  const first = (fin ? 0x80 : 0) | opcode
  if (payload.length < 126) return Buffer.concat([Buffer.from([first, payload.length]), payload])
  const header = Buffer.alloc(4)
  header[0] = first
  header[1] = 126
  header.writeUInt16BE(payload.length, 2)
  return Buffer.concat([header, payload])
}

type Stream = { written: number; closed: Promise<void> }

/** Loopback WS server: accepts the upgrade, then hands the raw socket to `script`. */
async function startServer(
  t: TestContext,
  script: (socket: Socket, stream: Stream) => void,
): Promise<{ url: URL; stream: Stream }> {
  let markClosed!: () => void
  const stream: Stream = { written: 0, closed: new Promise<void>(r => (markClosed = r)) }
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    socket.once('close', () => markClosed())
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + WS_GUID)
      .digest('base64')
    socket.write(
      `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    script(socket, stream)
  })
  t.after(() => server.closeAllConnections())
  const handle = await listenDisposable(t, server)
  return { url: new URL(`${handle.origin}/socket`), stream }
}

/** One non-FIN text frame, then 8 KiB continuation frames until the client goes away. */
function endlessContinuations(socket: Socket, stream: Stream): void {
  const chunk = Buffer.alloc(8 * 1024, 0x61)
  const opener = serverFrame(0x1, false, chunk)
  socket.write(opener)
  stream.written += opener.length
  const pump = (): void => {
    if (socket.destroyed) return
    const frame = serverFrame(0x0, false, chunk)
    stream.written += frame.length
    if (socket.write(frame)) setImmediate(pump)
    else socket.once('drain', pump)
  }
  setImmediate(pump)
}

const wireOptions = {
  headers: {},
  subprotocols: undefined,
  sendMessages: [],
  maxFrames: 1,
  maxBytes: BUDGET,
  timeoutMs: 4_000,
  rejectUnauthorized: true,
  egress: { proxy: null, mtls: null },
  live: recordingWsLiveHooks().live,
  logicalHost: null,
}

test('endless continuation frames are cut off at the broker byte budget', TEST_OPTS, async t => {
  const { url, stream } = await startServer(t, endlessContinuations)
  const started = Date.now()
  const result = await defaultWsTransport(url, LOOPBACK, new AbortController().signal, wireOptions)
  assert.equal(result.connected, true)
  assert.match(
    result.error ?? '',
    /WebSocket byte budget exhausted \(\d+ buffered byte\(s\) exceed the 65536-byte/,
  )
  assert.deepEqual(result.frames, [])
  await stream.closed
  // Stopped on the budget, not the 4s probe timeout.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'endless-continuation-frames-are-cut-off',
    ms: Date.now() - started,
    budgetMs: 2_000,
  })
})

test(
  'session over budget rejects the receiver, closes, and releases buffered bytes',
  TEST_OPTS,
  async t => {
    const { url, stream } = await startServer(t, endlessContinuations)
    const session = await WebSocketSession.connect(url, LOOPBACK, {
      egress: { proxy: null, mtls: null },
      maxBufferedBytes: BUDGET,
      timeoutMs: 2_000,
    })
    assert.equal(failureOf(await session.nextMessage(3_000)).kind, 'byte_budget')
    await stream.closed
    assert.equal(session.isOpen, false)
    assert.equal(failureOf(await session.nextFrame(50)).kind, 'byte_budget')
  },
)

test(
  'clean twin: a fragmented message under the budget reassembles unchanged',
  TEST_OPTS,
  async t => {
    const parts = ['alpha-', 'b'.repeat(20 * 1024), '-omega']
    const { url } = await startServer(t, socket => {
      socket.write(serverFrame(0x1, false, Buffer.from(parts[0]!)))
      socket.write(serverFrame(0x0, false, Buffer.from(parts[1]!)))
      socket.write(serverFrame(0x0, true, Buffer.from(parts[2]!)))
    })
    const result = await defaultWsTransport(
      url,
      LOOPBACK,
      new AbortController().signal,
      wireOptions,
    )
    assert.equal(result.error, null)
    assert.equal(result.frames.length, 1)
    assert.equal(result.frames[0]?.rawBytes.toString('utf8'), parts.join(''))
    assert.equal(result.frames[0]?.rawBytes.length, Buffer.byteLength(parts.join('')))
    assert.equal(result.captureTruncated, false)
  },
)

test(
  'a large frame delivered in many small chunks reassembles byte for byte',
  TEST_OPTS,
  async t => {
    const payload = Buffer.from(Array.from({ length: 40_000 }, (_, i) => 97 + (i % 26)))
    const wire = Buffer.concat([
      serverFrame(0x1, true, payload),
      serverFrame(0x1, true, Buffer.from('next')),
    ])
    const { url } = await startServer(t, socket => {
      socket.setNoDelay(true)
      let at = 0
      const pump = (): void => {
        if (socket.destroyed || at >= wire.length) return
        socket.write(wire.subarray(at, (at += 997)))
        setImmediate(pump)
      }
      pump()
    })
    const options = { ...wireOptions, maxFrames: 2 }
    const result = await defaultWsTransport(url, LOOPBACK, new AbortController().signal, options)
    assert.equal(result.error, null)
    assert.deepEqual(
      result.frames.map(f => f.rawBytes.toString()),
      [payload.toString(), 'next'],
    )
  },
)
