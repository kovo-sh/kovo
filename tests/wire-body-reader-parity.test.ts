/**
 * One response-body reader, one outcome per body, whatever transport carried it. Every case is served by a real
 * 127.0.0.1 server over HTTP/1.1 and h2c and read through `readWireBody`; the production entrypoints (pinned HTTP/1.1
 * dial, h2 collector, `egressFetch`, `egressFetchStream`) are checked against the same responses.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { get, request, type IncomingHttpHeaders, type IncomingMessage } from 'node:http'
import {
  createServer as createH2Server,
  connect as h2Connect,
  type Http2Server,
  type ServerHttp2Stream,
} from 'node:http2'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import {
  brotliCompressSync,
  deflateRawSync,
  deflateSync,
  gzipSync,
  zstdCompressSync,
} from 'node:zlib'
import { parseRawHeadersNullProto } from '../src/server/boundary/egress/gateway-headers.ts'
import {
  egressFetch,
  egressFetchStream,
  egressRawHttp1,
} from '../src/server/boundary/egress/gateway.ts'
import { readWireBody } from '../src/server/boundary/egress/wire-body-reader.ts'
import {
  collectH2Body,
  watchH2EndStream,
  normalizeH2ResponseHeaders,
} from '../src/server/boundary/transport/transport-h2.ts'
import type { WireBodyCapture } from '../src/server/core/http/wire-contracts.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { listenDisposable } from './helpers/disposable.ts'

interface Served {
  status?: number
  headers?: Record<string, string>
  /** Each entry is one HTTP/1.1 chunk / one h2 DATA write, so the reader sees these exact boundaries. */
  chunks: readonly Buffer[]
}

const TEXT = JSON.stringify({ rows: Array.from({ length: 500 }, (_, id) => ({ id })) })
const CAP = BROKER_RESPONSE_BODY_HARD_MAX_BYTES
/** A valid RFC 1951 stream (one stored block, `A`) whose padding bits make its first nibble look like zlib. */
const PADDED_RAW_DEFLATE = Buffer.from('080100feff41010000ffff', 'hex')

const oneByteThenRest = (b: Buffer) => [b.subarray(0, 1), b.subarray(1)]
const everyByte = (b: Buffer) => Array.from(b, (_, i) => b.subarray(i, i + 1))
const coded = (coding: string, chunks: readonly Buffer[], type = 'application/json'): Served => ({
  headers: { 'content-type': type, 'content-encoding': coding },
  chunks,
})

async function serve(t: TestContext, served: Served) {
  const status = served.status ?? 200
  const { port } = await listenDisposable(t, (req, res) => {
    req.resume()
    res.writeHead(status, served.headers ?? {})
    for (const chunk of served.chunks) res.write(chunk)
    res.end()
  })
  const h2: Http2Server & { closeAllConnections?: () => void } = createH2Server()
  h2.on('stream', (stream: ServerHttp2Stream) => {
    stream.on('error', () => {}) // the reader cancels cut bodies
    stream.respond({ ':status': status, ...served.headers })
    if (stream.destroyed || stream.writableEnded) return
    for (const chunk of served.chunks) stream.write(chunk)
    stream.end()
  })
  h2.listen(0, '127.0.0.1')
  await once(h2, 'listening')
  const session = h2Connect(`http://127.0.0.1:${(h2.address() as AddressInfo).port}`)
  t.after(() => {
    session.destroy()
    h2.closeAllConnections?.()
    h2.close()
  })

  const readH1 = (cap: number, whole: number | null, method: string) =>
    new Promise<{ capture: WireBodyCapture; headers: IncomingHttpHeaders }>((resolve, reject) => {
      const req = request({ host: '127.0.0.1', port, method, agent: false }, res => {
        let done = false
        readWireBody({
          wire: res,
          exchange: { method, status: res.statusCode ?? 0 },
          headers: parseRawHeadersNullProto(res.rawHeaders),
          cap,
          wholeBodyMaxBytes: whole,
          label: 'loopback H1',
          hears: null,
          isDone: () => done,
          wireComplete: () => res.complete,
          cancelWire: () => res.destroy(),
          trailers: () => res.trailers,
          settle: (capture, headers) => {
            done = true
            resolve({ capture, headers })
          },
          fail: err => {
            done = true
            reject(err)
          },
        })
      })
      req.on('error', reject)
      req.end()
    })

  const openH2 = async (method: string) => {
    const stream = session.request({ ':path': '/', ':method': method })
    const endStreamSeen = watchH2EndStream(stream)
    const [raw] = (await once(stream, 'response')) as [
      Parameters<typeof normalizeH2ResponseHeaders>[0],
    ]
    return {
      stream,
      endStreamSeen,
      exchange: { method, status: Number(raw[':status']) },
      headers: normalizeH2ResponseHeaders(raw),
    }
  }

  const readH2 = async (cap: number, whole: number | null, method: string) => {
    const { stream, exchange, headers } = await openH2(method)
    return new Promise<{ capture: WireBodyCapture; headers: IncomingHttpHeaders }>(
      (resolve, reject) => {
        let done = false
        readWireBody({
          wire: stream,
          exchange,
          headers,
          cap,
          wholeBodyMaxBytes: whole,
          label: 'loopback H2',
          hears: null,
          isDone: () => done,
          wireComplete: () => stream.readableEnded,
          cancelWire: () => stream.close(8),
          trailers: () => ({}),
          settle: (capture, out) => {
            done = true
            resolve({ capture, headers: out })
          },
          fail: err => {
            done = true
            reject(err)
          },
        })
      },
    )
  }

  return {
    origin: `http://127.0.0.1:${port}`,
    /** Both transports must settle the same capture (streams differ only in host ticks, so callers compare those). */
    read: async (o: { cap?: number; whole?: number | null; method?: string } = {}) => {
      const args = [o.cap ?? CAP, o.whole ?? null, o.method ?? 'GET'] as const
      return [await readH1(...args), await readH2(...args)] as const
    },
    dialH1: (method = 'GET') =>
      egressRawHttp1(
        new URL(`http://parity.local:${port}/`),
        { address: '127.0.0.1', family: 4 },
        { method, readBody: true, maxBodyBytes: CAP, signal: AbortSignal.timeout(10_000) },
      ),
    dialH2: async (method = 'GET') => {
      const { stream, endStreamSeen, exchange, headers } = await openH2(method)
      return collectH2Body(stream, endStreamSeen, exchange, headers, CAP, null)
    },
  }
}

function assertComplete(capture: WireBodyCapture, bytes: Buffer, label: string): void {
  assert.equal(capture.kind, 'complete', label)
  if (capture.kind === 'complete') assert.ok(capture.rawBytes.equals(bytes), label)
}

test('every supported coding settles the same complete bytes on H1 and H2, whatever the chunk boundaries', async t => {
  const text = Buffer.from(TEXT)
  const cases: [string, string, Buffer, Buffer][] = [
    ['identity', 'identity', text, text],
    ['gzip', 'gzip', gzipSync(text), text],
    ['br', 'br', brotliCompressSync(text), text],
    ['zstd', 'zstd', zstdCompressSync(text), text],
    ['gzip then br', 'gzip, br', brotliCompressSync(gzipSync(text)), text],
    ['zlib deflate', 'deflate', deflateSync(text), text],
    ['raw deflate', 'deflate', deflateRawSync(text), text],
    ['padded raw deflate', 'deflate', PADDED_RAW_DEFLATE, Buffer.from('A')],
  ]
  for (const [name, coding, wire, expected] of cases) {
    for (const chunks of [[wire], oneByteThenRest(wire), everyByte(wire)]) {
      const label = `${name} in ${chunks.length} chunks`
      const server = await serve(t, coded(coding, chunks))
      for (const { capture, headers } of await server.read()) {
        assertComplete(capture, expected, label)
        const kept = coding === 'identity' ? coding : undefined
        assert.equal(headers['content-encoding'], kept, label)
      }
    }
  }
})

test('all production entrypoints decode a deflate body split after its first byte', async t => {
  for (const wire of [deflateSync(TEXT), deflateRawSync(TEXT)]) {
    const server = await serve(t, coded('deflate', oneByteThenRest(wire)))
    assert.equal((await server.dialH1()).body, TEXT)
    assert.equal((await server.dialH2()).body, TEXT)
    for (const fetchLike of [egressFetch, egressFetchStream]) {
      const policy = { allowLoopbackOrigin: (o: string) => o === server.origin }
      assert.equal(await (await fetchLike(server.origin, {}, policy)).text(), TEXT)
    }
  }
})

test('a corrupt or cut coded body is a decode_error, and the production readers reject it', async t => {
  const corrupt = Buffer.from(gzipSync(TEXT))
  corrupt.fill(0xff, 12, 40)
  const cases: [string, Served][] = [
    ['corrupt gzip', coded('gzip', [corrupt])],
    ['cut gzip', coded('gzip', [gzipSync(TEXT).subarray(0, -9)])],
    ['one-byte deflate', coded('deflate', [Buffer.from([0x78])])],
    ['corrupt event stream', coded('gzip', [corrupt], 'text/event-stream')],
  ]
  for (const [name, served] of cases) {
    const server = await serve(t, served)
    for (const { capture } of await server.read()) {
      assert.equal(capture.kind, 'decode_error', name)
      if (capture.kind !== 'decode_error') continue
      assert.equal(capture.contentEncoding, served.headers!['content-encoding'], name)
      assert.match(capture.code, /^Z_/, name)
    }
    await assert.rejects(server.dialH1(), /Response body is not valid (gzip|deflate)/, name)
    await assert.rejects(server.dialH2(), /Response body is not valid (gzip|deflate)/, name)
  }
})

test('an unknown coding is unsupported_encoding with or without bytes; a coded empty body is complete', async t => {
  for (const type of ['application/json', 'text/event-stream']) {
    for (const size of [0, 20]) {
      const server = await serve(t, coded('lz4', size ? [Buffer.alloc(size, 1)] : [], type))
      for (const { capture, headers } of await server.read()) {
        assert.equal(capture.kind, 'unsupported_encoding')
        if (capture.kind !== 'unsupported_encoding') continue
        assert.equal(capture.contentEncoding, 'lz4')
        assert.equal(capture.hadWireBytes, size > 0)
        assert.equal(headers['content-encoding'], 'lz4')
      }
      const settled = await server.dialH1()
      assert.deepEqual([settled.body, settled.bodyTruncated], ['', size > 0])
    }
  }
  const empty = await serve(t, coded('deflate', []))
  for (const { capture } of await empty.read()) assertComplete(capture, Buffer.alloc(0), 'empty')
})

test('a bodiless response never becomes a stream or a decoded body; its 200 twin does', async t => {
  const events = [gzipSync('data: one\n\n')]
  const headers = { 'content-type': 'text/event-stream', 'content-encoding': 'gzip' }
  for (const status of [204, 205, 304]) {
    const server = await serve(t, { status, headers, chunks: [] })
    for (const { capture } of await server.read()) {
      assert.deepEqual(capture, { kind: 'bodiless', reason: String(status) })
    }
    for (const settled of [await server.dialH1(), await server.dialH2()]) {
      assert.equal(settled.sseCapture, undefined, `${status} attests no event stream`)
      assert.deepEqual([settled.body, settled.bodyTruncated], ['', false])
    }
  }
  const ok = await serve(t, { headers, chunks: events })
  for (const { capture } of await ok.read({ method: 'HEAD' })) {
    assert.deepEqual(capture, { kind: 'bodiless', reason: 'head' })
  }
  for (const { capture } of await ok.read()) {
    assert.equal(capture.kind, 'stream_horizon')
    if (capture.kind !== 'stream_horizon' || capture.codec !== 'sse') assert.fail('expected sse')
    assert.equal(capture.horizon.kind, 'complete_eof')
    assert.deepEqual(
      capture.sseCapture.events.map(e => e.data),
      ['one'],
    )
  }
  for (const settled of [await ok.dialH1(), await ok.dialH2()]) {
    assert.equal(settled.sseCapture?.events.length, 1)
  }
})

test('an NDJSON body settles its horizon without an SSE capture', async t => {
  const chunks = [Buffer.from('{"a":1}\n{"a"'), Buffer.from(':2}\n')]
  const server = await serve(t, { headers: { 'content-type': 'application/x-ndjson' }, chunks })
  for (const { capture } of await server.read()) {
    if (capture.kind !== 'stream_horizon') assert.fail(capture.kind)
    assert.equal(capture.codec, 'ndjson')
    assert.equal(capture.utf8Text, '{"a":1}\n{"a":2}\n')
    assert.equal(capture.horizon.linksTruncated, false)
  }
})

test('a body under the cap is complete; past it is a cut prefix, whole only for the browser', async t => {
  const under = Buffer.alloc(2_400_000, 'a')
  const over = Buffer.alloc(CAP + 300_000, 'b')
  const small = await serve(t, { chunks: [under] })
  for (const { capture } of await small.read()) assertComplete(capture, under, '2.4 MB')
  const large = await serve(t, { chunks: [over] })
  for (const whole of [null, over.length]) {
    for (const { capture } of await large.read({ whole })) {
      if (capture.kind !== 'truncated') assert.fail(capture.kind)
      assert.equal(capture.capBytes, CAP)
      assert.equal(capture.prefixBytes.length, CAP)
      assert.equal(capture.browserFulfillWholeBytes?.length, whole ?? undefined)
    }
  }
})

test('a connection lost mid-body rejects: a wire failure is never a capture', async t => {
  const wire = gzipSync(TEXT)
  const { port } = await listenDisposable(t, (_req, res) => {
    res.writeHead(200, { 'content-encoding': 'gzip', 'content-length': String(wire.length) })
    res.write(wire.subarray(0, 30), () => res.destroy())
  })
  const outcome = new Promise<WireBodyCapture>((resolve, reject) => {
    get({ host: '127.0.0.1', port, agent: false }, (res: IncomingMessage) => {
      let done = false
      readWireBody({
        wire: res,
        exchange: { method: 'GET', status: 200 },
        headers: parseRawHeadersNullProto(res.rawHeaders),
        cap: CAP,
        wholeBodyMaxBytes: null,
        label: 'loopback H1',
        hears: null,
        isDone: () => done,
        wireComplete: () => res.complete,
        cancelWire: () => res.destroy(),
        trailers: () => res.trailers,
        settle: capture => {
          done = true
          resolve(capture)
        },
        fail: err => {
          done = true
          reject(err)
        },
      })
    }).on('error', reject)
  })
  await assert.rejects(outcome, err => !/not valid gzip/.test(String(err)))
})

test('reserved prototype header names never reach the settled headers', async t => {
  const headers = { 'content-type': 'text/plain', ['__proto__']: 'x', constructor: 'y' }
  const server = await serve(t, { headers, chunks: [Buffer.from('ok')] })
  const settled = await server.dialH1()
  assert.equal(settled.body, 'ok')
  assert.equal(Object.getPrototypeOf(settled.headers), null)
  assert.deepEqual(
    Object.keys(settled.headers).filter(k => k === '__proto__' || k === 'constructor'),
    [],
  )
})
