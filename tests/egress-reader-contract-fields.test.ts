/**
 * Layer-1 reader wire-custody contract (seam rule R1, both directions): every reader settles exactly its declared
 * contract, and that contract carries the lossless wire custody (`rawBytes`, `locationCount`, `headerTruncated`), which
 * `RequestBroker` projects onto `BrokerExchangeResult` (`rawResponseBodyBase64` / `locationCount` / `headerTruncated`,
 * threaded on by `LiveEgress`). Covered: shared capped reader, pinned H1 dial (body + HEAD), pinned H2 dial, proxied H1
 * reader, and the broker's H1 + native H2 exchange paths. Real 127.0.0.1 HTTP/1.1 and h2c servers.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, get as httpGet, type IncomingMessage } from 'node:http'
import {
  createServer as createH2Server,
  type ServerHttp2Session,
  type ServerHttp2Stream,
} from 'node:http2'
import type { AddressInfo } from 'node:net'
import { PassThrough } from 'node:stream'
import { test, type TestContext } from 'node:test'
import { egressHttp2, egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import { readCappedResponseBody } from '../src/server/boundary/egress/gateway-http1.ts'
import type { CappedResponseBody } from '../src/server/boundary/egress/gateway-http1.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import { readProxiedHttp1Response } from '../src/server/boundary/transport/transport-proxy-h1.ts'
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
/** `EgressHttp2Response` members (gateway-types.ts); `egressIp` is optional. */
const HTTP2_CONTRACT = new Set([
  'status',
  'headers',
  'rawHeaders',
  'body',
  'bodyBytes',
  'bodyTruncated',
  'trailers',
  'pinnedAddress',
  'egressIp',
  'durationMs',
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

// node:http2 servers refuse a multi-value `location`, so the H2 raw-pair count is pinned on one line.
async function h2Loopback(t: TestContext): Promise<string> {
  const server = createH2Server()
  const sessions = new Set<ServerHttp2Session>()
  server.on('session', s => {
    sessions.add(s)
    s.once('close', () => sessions.delete(s))
  })
  server.on('stream', (stream: ServerHttp2Stream) => {
    stream.resume()
    stream.respond(
      {
        ':status': 200,
        'content-type': 'application/octet-stream',
        location: '/a',
        'x-long': LONG_HEADER,
      },
      { waitForTrailers: true },
    )
    stream.on('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }))
    stream.end(BINARY_BODY)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    for (const s of sessions) s.destroy()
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

test('shared capped reader settles the CappedResponseBody contract with exact (non-UTF-8) rawBytes', async () => {
  const wire = new PassThrough()
  const settled = new Promise<CappedResponseBody>((resolve, reject) => {
    let done = false
    readCappedResponseBody({
      wire,
      headers: { 'content-type': 'application/octet-stream' },
      cap: 1024,
      label: 'contract wire',
      isDone: () => done,
      wireComplete: () => true,
      cancelWire: () => wire.destroy(),
      trailers: () => ({}),
      settle: body => {
        done = true
        resolve(body)
      },
      fail: reject,
    })
  })
  wire.end(BINARY_BODY)
  const body = await settled
  assert.deepEqual(body.rawBytes, BINARY_BODY)
  assert.equal(body.body, BINARY_BODY.toString('utf8'))
  assert.deepEqual(Object.keys(body).sort(), [...CAPPED_BODY_CONTRACT].sort())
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

test('pinned HTTP/2 dial settles wire custody and nothing outside EgressHttp2Response', async t => {
  const origin = await h2Loopback(t)
  const res = await egressHttp2(
    `${origin}/x`,
    { method: 'GET', signal: AbortSignal.timeout(4_000) },
    { allowLocalLab: true, allowedOrigins: [origin], pinnedAddresses: ['127.0.0.1'] },
  )
  assert.equal(res.status, 200)
  assert.deepEqual(res.rawBytes, BINARY_BODY)
  assert.equal(res.locationCount, 1)
  assert.equal(res.headerTruncated, true)
  assert.deepEqual(
    { ...res.trailers },
    { 'grpc-status': '0' },
    'the trailing HEADERS frame is settled',
  )
  assert.deepEqual(undeclared(res, HTTP2_CONTRACT), [])
})

test('proxied HTTP/1.1 reader settles the same wire custody as the direct dial (body + HEAD)', async t => {
  const origin = await h1Loopback(t)
  for (const method of ['GET', 'HEAD']) {
    const res = await new Promise<RawHttpResponse>((resolve, reject) => {
      let done = false
      httpGet(`${origin}/x`, { agent: false, method }, (msg: IncomingMessage) => {
        readProxiedHttp1Response(msg, {
          methodName: method,
          readBody: true,
          cap: 1024,
          tls: undefined,
          egressIp: undefined,
          isDone: () => done,
          markDone: () => {
            done = true
          },
          trackDecomp: () => {},
          resolve,
          fail: reject,
        })
      }).once('error', reject)
    })
    assert.deepEqual(res.rawBytes, method === 'GET' ? BINARY_BODY : Buffer.alloc(0))
    assert.equal(res.locationCount, 2)
    assert.equal(res.headerTruncated, true)
  }
})

test('RequestBroker consumes reader custody on the H1 and native H2 exchange paths', async t => {
  const h1 = await h1Loopback(t)
  const h2 = await h2Loopback(t)
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    try {
      const sig = AbortSignal.timeout(5_000)
      const viaH1 = await broker.executeHttp(
        { hopCustody: 'host_choreography', origin: h1, method: 'GET', pathAndQuery: '/x' },
        grantFor(h1),
        sig,
      )
      const viaH2 = await broker.executeHttp2Exchange(
        { hopCustody: 'host_choreography', origin: h2, method: 'GET', pathAndQuery: '/x' },
        grantFor(h2),
        sig,
      )
      for (const [res, locations] of [
        [viaH1, 2],
        [viaH2, 1],
      ] as const) {
        assert.equal(res.status, 200)
        assert.deepEqual(
          Buffer.from(res.rawResponseBodyBase64 ?? '', 'base64'),
          BINARY_BODY,
          'rawBytes -> base64 custody',
        )
        assert.equal(res.locationCount, locations, 'reader locationCount reaches the exchange')
        assert.equal(res.headerTruncated, true)
      }
    } finally {
      await broker.closeTransport()
    }
  })
})
