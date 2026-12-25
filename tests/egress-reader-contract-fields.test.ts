/**
 * Layer-1 reader wire-custody contract (seam rule R1, both directions): every reader settles exactly its declared
 * contract, and that contract carries the lossless wire custody (`rawBytes`, `locationCount`, `headerTruncated`), which
 * `RequestBroker` projects onto `BrokerExchangeResult` (`rawResponseBodyBase64` / `locationCount` / `headerTruncated`,
 * threaded on by `LiveEgress`). Covered: shared capped reader, pinned H1 dial (body + HEAD), proxied H1
 * reader, and the broker's H1 exchange path. Real 127.0.0.1 HTTP/1.1 servers.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { PassThrough } from 'node:stream'
import { test, type TestContext } from 'node:test'
import {
  brotliCompressSync,
  deflateRawSync,
  deflateSync,
  gzipSync,
  zstdCompressSync,
} from 'node:zlib'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import { readCappedResponseBody } from '../src/server/boundary/egress/gateway-http1.ts'
import type { CappedResponseBody } from '../src/server/boundary/egress/gateway-http1.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  createHttpTransport,
  resolveTransportConfig,
} from '../src/server/boundary/transport/transport.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { withEnv } from './helpers/with-env.ts'

const CUSTODY = ['rawBytes', 'locationCount', 'headerTruncated', 'setCookieLineTruncated']
/** `EgressRawHttp1Response` members (gateway-types.ts); `tls` / `egressIp` are optional. */
const RAW_HTTP1_CONTRACT = new Set([
  'status',
  'headers',
  'body',
  'bodyBytes',
  'bodyTruncated',
  'trailers',
  'tls',
  'egressIp',
  ...CUSTODY,
])
const CAPPED_BODY_CONTRACT = [
  'body',
  'rawBytes',
  'bodyBytes',
  'bodyTruncated',
  'headers',
  'trailers',
]
/**
 * Non-UTF-8 body: lossy through `toString('utf8')`, so only `rawBytes` keeps it. No archive magic: a ZIP local-file
 * header without a readable directory is an unscannable archive, whose custody the broker withholds (fail closed).
 */
const BINARY_BODY = Buffer.from([0x00, 0x01, 0x02, 0x03, 0xff, 0xfe, 0x80, 0xc3, 0x28])
const LONG_HEADER = 'v'.repeat(4096)

function undeclared(value: object, contract: ReadonlySet<string>): string[] {
  return Object.keys(value).filter(k => !contract.has(k))
}

async function h1Loopback(t: TestContext): Promise<string> {
  const server = createServer((req, res) => {
    req.resume()
    res.writeHead(200, [
      ['content-type', 'application/octet-stream'],
      ['location', '/a'],
      ['location', '/b'],
      ['x-long', LONG_HEADER],
    ])
    res.end(BINARY_BODY)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 1,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
  }
}

/** Settle `chunks` through the shared capped reader. */
function readCapped(
  headers: Record<string, string>,
  chunks: readonly Buffer[],
  cap = 1024,
): Promise<CappedResponseBody> {
  const wire = new PassThrough()
  const settled = new Promise<CappedResponseBody>((resolve, reject) => {
    let done = false
    readCappedResponseBody({
      wire,
      exchange: { method: 'GET', status: 200 },
      headers,
      cap,
      wholeBodyMaxBytes: null,
      label: 'contract wire',
      isDone: () => done,
      wireComplete: () => true,
      cancelWire: () => wire.destroy(),
      trailers: () => ({}),
      settle: body => {
        done = true
        resolve(body)
      },
      fail: err => {
        done = true
        reject(err)
      },
    })
  })
  for (const chunk of chunks) wire.write(chunk)
  wire.end()
  return settled
}

test('shared capped reader settles the CappedResponseBody contract with exact (non-UTF-8) rawBytes', async () => {
  const body = await readCapped({ 'content-type': 'application/octet-stream' }, [BINARY_BODY])
  assert.deepEqual(body.rawBytes, BINARY_BODY)
  assert.equal(body.body, BINARY_BODY.toString('utf8'))
  assert.deepEqual(Object.keys(body).sort(), [...CAPPED_BODY_CONTRACT].sort())
})

test('shared capped reader undoes every supported content coding, right to left, whatever the chunking', async () => {
  const text = JSON.stringify({ rows: Array.from({ length: 4_000 }, (_, id) => ({ id })) })
  const cases: [string, Buffer][] = [
    ['gzip, br', brotliCompressSync(gzipSync(text))],
    ['deflate, gzip', gzipSync(deflateSync(text))],
    ['GZIP , identity', gzipSync(text)],
    ['deflate', deflateSync(text)],
    ['deflate', deflateRawSync(text)],
    ['deflate', deflateRawSync(text, { level: 0 })],
    ['zstd', zstdCompressSync(text)],
    ['identity', Buffer.from(text)],
  ]
  for (const [coding, wire] of cases) {
    for (const chunks of [[wire], [wire.subarray(0, 1), wire.subarray(1)]]) {
      const read = await readCapped({ 'content-encoding': coding }, chunks, 1024 * 1024)
      assert.equal(read.body, text, coding)
      assert.equal(read.bodyTruncated, false, coding)
      assert.equal(read.headers['content-encoding'], coding === 'identity' ? coding : undefined)
    }
    const cut = readCapped({ 'content-encoding': coding }, [wire.subarray(0, -9)], 1024 * 1024)
    if (coding !== 'identity') await assert.rejects(cut, /unexpected end of file/, coding)
    else assert.equal((await cut).body.length, text.length - 9)
  }
})

test('an unsupported content coding settles an empty cut capture, never raw bytes stamped complete', async () => {
  for (const type of ['application/json', 'text/event-stream', 'application/x-ndjson']) {
    for (const coding of [
      'x-unknown',
      'compress',
      'gzip, x-unknown',
      'x-unknown, gzip',
      'utf-8, x-unknown',
    ]) {
      const headers = { 'content-type': type, 'content-encoding': coding }
      const read = await readCapped(headers, [gzipSync('{"a":1}')])
      assert.equal(read.bodyTruncated, true, `${type} ${coding}`)
      assert.equal(read.body, '')
      assert.equal(read.bodyBytes, 0)
      assert.equal(read.wholeBytes, undefined)
      assert.equal(read.headers['content-encoding'], coding)
    }
  }
})

test('a charset mislabeled as a content coding is no layer: the body reads as sent, real codings are undone', async () => {
  const text = '{"note":"caf\u00e9"}'
  for (const coding of ['utf-8', 'UTF8', 'iso-8859-1', 'identity, utf-8']) {
    const read = await readCapped({ 'content-encoding': coding }, [Buffer.from(text)])
    assert.deepEqual([read.body, read.bodyTruncated], [text, false], coding)
    assert.equal(read.headers['content-encoding'], coding)
  }
  for (const coding of ['gzip, utf-8', 'utf-8, gzip']) {
    const read = await readCapped({ 'content-encoding': coding }, [gzipSync(text)])
    assert.deepEqual([read.body, read.bodyTruncated], [text, false], coding)
  }
  const sse = { 'content-type': 'text/event-stream', 'content-encoding': 'utf-8' }
  const stream = await readCapped(sse, [Buffer.from('data: one\n\n')])
  assert.deepEqual(
    stream.sseCapture?.events.map(e => e.data),
    ['one'],
  )
})

test('a coded response with no body bytes is a whole empty body', async () => {
  for (const coding of ['gzip', 'br', 'zstd', 'deflate, gzip', 'x-unknown']) {
    const read = await readCapped({ 'content-encoding': coding }, [])
    assert.deepEqual([read.body, read.bodyTruncated], ['', false], coding)
  }
})

test('an event stream in stacked codings is decoded before its events are read', async () => {
  const wire = brotliCompressSync(gzipSync('data: one\n\ndata: two\n\n'))
  const headers = { 'content-type': 'text/event-stream', 'content-encoding': 'gzip, br' }
  const read = await readCapped(headers, [wire])
  assert.deepEqual(
    read.sseCapture?.events.map(e => e.data),
    ['one', 'two'],
  )
  assert.equal(read.bodyTruncated, false)
})

test('pinned HTTP/1.1 dial settles wire custody and nothing outside EgressRawHttp1Response (body + HEAD)', async t => {
  const port = new URL(await h1Loopback(t)).port
  const lo = { address: '127.0.0.1', family: 4 }
  for (const method of ['GET', 'HEAD']) {
    const res = await egressRawHttp1(new URL(`http://contract.local:${port}/x`), lo, {
      method,
      readBody: true,
      maxBodyBytes: 1024,
      signal: AbortSignal.timeout(4_000),
    })
    assert.equal(res.status, 200)
    assert.deepEqual(res.rawBytes, method === 'GET' ? BINARY_BODY : Buffer.alloc(0))
    assert.equal(res.locationCount, 2, `${method}: raw Location lines counted before parser dedupe`)
    assert.equal(res.headerTruncated, true, `${method}: over-ceiling header attested`)
    assert.deepEqual(undeclared(res, RAW_HTTP1_CONTRACT), [], `${method} settled undeclared fields`)
  }
})

test('proxied HTTP/1.1 reader settles the same wire custody as the direct dial (body + HEAD)', async t => {
  // The loopback server answers an absolute-form request as an `http:` egress proxy would.
  const port = Number(new URL(await h1Loopback(t)).port)
  const transport = createHttpTransport(
    resolveTransportConfig({}, { proxy: { protocol: 'http:', host: '127.0.0.1', port } }),
    async () => assert.fail('a proxied request reached the direct dial'),
    liveHostRuntime,
  )
  t.after(() => transport.close())
  const lo = { address: '127.0.0.1', family: 4 }
  for (const method of ['GET', 'HEAD']) {
    const signal = AbortSignal.timeout(4_000)
    const options = { method, readBody: true, maxBodyBytes: 1024 }
    const res = await transport(new URL('http://contract.local/x'), lo, signal, options)
    assert.deepEqual(res.rawBytes, method === 'GET' ? BINARY_BODY : Buffer.alloc(0))
    assert.equal(res.locationCount, 2)
    assert.equal(res.headerTruncated, true)
  }
})

test('RequestBroker consumes reader custody on the H1 exchange path', async t => {
  const h1 = await h1Loopback(t)
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    try {
      const sig = AbortSignal.timeout(5_000)
      const viaH1 = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: h1,
          method: 'GET',
          pathAndQuery: '/x',
        },
        grantFor(h1),
        sig,
      )
      assert.equal(viaH1.status, 200)
      assert.deepEqual(
        Buffer.from(viaH1.rawResponseBodyBase64 ?? '', 'base64'),
        BINARY_BODY,
        'rawBytes -> base64 custody',
      )
      assert.equal(viaH1.locationCount, 2, 'reader locationCount reaches the exchange')
      assert.equal(viaH1.headerTruncated, true)
    } finally {
      await broker.closeTransport()
    }
  })
})
