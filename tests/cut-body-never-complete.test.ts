/**
 * An HTTP/2 answer that the server cuts before it ends the stream (no END_STREAM) is never a whole answer, whatever its media
 * type: a proof may read what a whole body does not contain. Real loopback server and the real transport.
 */
import assert from 'node:assert/strict'
import { connect, performServerHandshake, type ServerHttp2Stream } from 'node:http2'
import type { Socket } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import { egressFetchStream, egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import { openPullWireReadableStream } from '../src/server/boundary/egress/wire-body-reader.ts'
import { watchH2EndStream } from '../src/server/boundary/transport/transport-h2.ts'
import {
  createHttpTransport,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest, listenDisposable } from './helpers/disposable.ts'

type Ending = 'whole' | 'session_destroyed' | 'goaway_then_socket_closed'

/** A loopback TCP server whose live sockets are destroyed after the test; resolves to its port. */
async function listenStream(t: TestContext, onSocket: (socket: Socket) => void): Promise<number> {
  const listener = await listenDisposableStream(fromTest(t), onSocket, { port: 0 })
  if (listener.kind !== 'tcp') assert.fail(listener.kind)
  return listener.port
}

async function read(t: TestContext, contentType: string, ending: Ending) {
  const port = await listenStream(t, socket => {
    const session = performServerHandshake(socket)
    session.on('error', () => {})
    session.on('stream', (stream: ServerHttp2Stream) => {
      stream.on('error', () => {})
      stream.respond({ ':status': 200, 'content-type': contentType })
      stream.write('first half;', () =>
        setTimeout(() => {
          if (ending === 'whole') return void stream.end('second half')
          if (ending === 'session_destroyed') return void stream.session?.destroy()
          stream.session?.goaway(0)
          setTimeout(() => stream.session?.socket.destroy(), 20)
        }, 50),
      )
    })
  })
  const transport = createHttpTransport(
    resolveTransportConfig({}, { http2: true }),
    async () => assert.fail('the h2 exchange fell back to HTTP/1.1'),
    liveHostRuntime,
  )
  t.after(() => transport.close())
  return transport(
    new URL(`http://127.0.0.1:${port}/`),
    { address: '127.0.0.1', family: 4 },
    AbortSignal.timeout(4_000),
    { method: 'GET', readBody: true, maxBodyBytes: 1 << 20 },
  )
}

describe('an HTTP/2 answer without a content length', () => {
  for (const type of ['text/plain', 'application/json', 'text/html']) {
    test(`${type}: the whole answer is whole`, async t => {
      const res = await read(t, type, 'whole')
      assert.equal(res.bodyTruncated, false)
      assert.equal(res.body, 'first half;second half')
    })
    for (const ending of ['session_destroyed', 'goaway_then_socket_closed'] as const)
      test(`${type}, ${ending}: a cut answer fails or says that it is cut`, async t => {
        const res = await read(t, type, ending).catch((error: unknown) => ({ error }))
        if ('error' in res) return
        assert.equal(
          res.bodyTruncated,
          true,
          JSON.stringify({ status: res.status, body: res.body }),
        )
      })
  }
})

const NO_ERROR = Buffer.alloc(4)
/** One raw frame (RFC 9113 §4.1) on stream `id`, for endings that Node's own server never sends. */
function frame(type: number, flags: number, id: number, payload: Buffer = Buffer.alloc(0)): Buffer {
  const head = Buffer.alloc(9)
  head.writeUIntBE(payload.length, 0, 3)
  head[3] = type
  head[4] = flags
  head.writeUInt32BE(id, 5)
  return Buffer.concat([head, payload])
}
const SETTINGS = frame(4, 0, 0)
/** `:status: 200` from the HPACK static table, END_HEADERS. */
const HEADERS = frame(1, 4, 1, Buffer.from([0x88]))
const DATA = frame(0, 0, 1, Buffer.from('first half;'))
const DATA_END_STREAM = frame(0, 1, 1, Buffer.from('second half'))
const RST_NO_ERROR = frame(3, 0, 1, NO_ERROR)
const GOAWAY_NO_ERROR = frame(7, 0, 0, Buffer.concat([Buffer.from([0, 0, 0, 1]), NO_ERROR]))

/** Answer stream 1 with `frames` in one TCP write, once the request's HEADERS frame arrived. */
async function rawServer(t: TestContext, frames: readonly Buffer[]): Promise<number> {
  const PREFACE_BYTES = 24
  return listenStream(t, socket => {
    socket.on('error', () => {})
    socket.write(SETTINGS)
    let pending = Buffer.alloc(0)
    let parsed = PREFACE_BYTES
    socket.on('data', (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk])
      while (pending.length >= parsed + 9) {
        const isHeaders = pending[parsed + 3] === 1
        parsed += 9 + pending.readUIntBE(parsed, 3)
        if (isHeaders) socket.write(Buffer.concat(frames))
      }
    })
  })
}

async function readRaw(t: TestContext, frames: readonly Buffer[]) {
  const port = await rawServer(t, frames)
  const transport = createHttpTransport(
    resolveTransportConfig({}, { http2: true }),
    async () => assert.fail('the h2 exchange fell back to HTTP/1.1'),
    liveHostRuntime,
  )
  t.after(() => transport.close())
  return transport(
    new URL(`http://127.0.0.1:${port}/`),
    { address: '127.0.0.1', family: 4 },
    AbortSignal.timeout(4_000),
    { method: 'GET', readBody: true, maxBodyBytes: 1 << 20 },
  )
}

describe('an HTTP/2 answer that ends in a reset without an error code', () => {
  test('END_STREAM makes it whole, with or without a reset after it', async t => {
    for (const tail of [[], [RST_NO_ERROR]]) {
      const res = await readRaw(t, [HEADERS, DATA, DATA_END_STREAM, ...tail])
      assert.deepEqual([res.body, res.bodyTruncated], ['first half;second half', false])
    }
  })
  test('END_STREAM on the response headers is a whole empty answer', async t => {
    const res = await readRaw(t, [frame(1, 5, 1, Buffer.from([0x88]))])
    assert.deepEqual([res.body, res.bodyTruncated], ['', false])
  })
  test('a reset or GOAWAY and reset before END_STREAM is a cut answer', async t => {
    for (const tail of [[RST_NO_ERROR], [GOAWAY_NO_ERROR, RST_NO_ERROR]]) {
      await assert.rejects(readRaw(t, [HEADERS, DATA, ...tail]), /closed prematurely mid-body/)
    }
  })
})

test('a pulled body closes only after END_STREAM; a cut one errors', async t => {
  const pull = async (frames: readonly Buffer[]) => {
    const session = connect(`http://127.0.0.1:${await rawServer(t, frames)}`)
    session.on('error', () => {})
    t.after(() => session.destroy())
    const wire = session.request({ ':path': '/' })
    const endStreamSeen = watchH2EndStream(wire)
    const body = openPullWireReadableStream({
      wire,
      decoding: { kind: 'identity' },
      maxBytes: 1 << 20,
      signal: AbortSignal.timeout(4_000),
      label: 'pulled h2',
      wireComplete: () => wire.readableEnded && endStreamSeen(),
      cancelWire: () => wire.close(8),
      release: () => {},
    })
    return new Response(body).text()
  }
  assert.equal(await pull([HEADERS, DATA, DATA_END_STREAM]), 'first half;second half')
  await assert.rejects(pull([HEADERS, DATA, RST_NO_ERROR]), /closed prematurely mid-body/)
})

describe('a gzip body with zero padding after its end, on HTTP/1.1', () => {
  const coded = gzipSync('whole answer')
  const dial = async (t: TestContext, ending: 'whole' | 'cut') => {
    const { port } = await listenDisposable(t, (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain', 'content-encoding': 'gzip' })
      res.write(Buffer.concat([coded, Buffer.alloc(8)]))
      setTimeout(() => {
        if (ending === 'cut') return void res.destroy()
        res.write(Buffer.alloc(200_000))
        res.end()
      }, 30)
    })
    const origin = `http://127.0.0.1:${port}`
    return {
      buffered: () =>
        egressRawHttp1(
          new URL(origin),
          { address: '127.0.0.1', family: 4 },
          {
            method: 'GET',
            readBody: true,
            maxBodyBytes: 1 << 20,
            signal: AbortSignal.timeout(4_000),
          },
        ).then(res => res.body),
      pulled: async () => {
        const policy = { allowLoopbackOrigin: (o: string) => o === origin }
        return (await egressFetchStream(origin, {}, policy)).text()
      },
    }
  }
  test('is whole once the wire ended', async t => {
    const read = await dial(t, 'whole')
    assert.equal(await read.buffered(), 'whole answer')
    assert.equal(await read.pulled(), 'whole answer')
  })
  test('fails when the wire is cut', async t => {
    const read = await dial(t, 'cut')
    await assert.rejects(read.buffered(), err => !/not valid gzip/.test(String(err)))
    await assert.rejects(read.pulled(), err => !/not valid gzip/.test(String(err)))
  })
})
