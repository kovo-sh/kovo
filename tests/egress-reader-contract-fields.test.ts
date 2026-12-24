/**
 * Layer-1 reader wire-custody contract (seam rule R1, both directions): every reader settles exactly its declared
 * contract, and that contract carries the lossless wire custody (`rawBytes`, `locationCount`, `headerTruncated`), which
 * `RequestBroker` projects onto `BrokerExchangeResult` (`rawResponseBodyBase64` / `locationCount` / `headerTruncated`,
 * threaded on by `LiveEgress`). Covered: shared capped reader, pinned H1 dial (body + HEAD), proxied H1
 * reader, and the broker's H1 exchange path. Real 127.0.0.1 HTTP/1.1 servers.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, get as httpGet, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { PassThrough } from 'node:stream'
import { test, type TestContext } from 'node:test'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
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

test('shared capped reader settles the CappedResponseBody contract with exact (non-UTF-8) rawBytes', async () => {
  const wire = new PassThrough()
  const settled = new Promise<CappedResponseBody>((resolve, reject) => {
    let done = false
    readCappedResponseBody({
      wire,
      headers: { 'content-type': 'application/octet-stream' },
      cap: 1024,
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
          wholeBodyMaxBytes: null,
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
