/**
 * Layer-1 readers settle only their declared response contract (seam rule R1, no hollow wiring): the shared capped
 * body reader and the pinned HTTP/1.1 dial must not attach producer-only fields (e.g. lossless byte buffers or raw
 * header counters) that the `EgressGateway` facade / `RawHttpResponse` types erase and no consumer ever reads.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { PassThrough } from 'node:stream'
import { test, type TestContext } from 'node:test'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import { readCappedResponseBody } from '../src/server/boundary/egress/gateway-http1.ts'
import type { CappedResponseBody } from '../src/server/boundary/egress/gateway-http1.ts'

/** `EgressRawHttp1Response` members (gateway-types.ts); `tls` / `egressIp` are optional. */
const RAW_HTTP1_CONTRACT = new Set([
  'status',
  'headers',
  'body',
  'bodyBytes',
  'bodyTruncated',
  'tls',
  'egressIp',
])
const CAPPED_BODY_CONTRACT = ['body', 'bodyBytes', 'bodyTruncated', 'headers']

function undeclared(value: object, contract: ReadonlySet<string>): string[] {
  return Object.keys(value).filter(k => !contract.has(k))
}

async function loopback(t: TestContext): Promise<number> {
  const server = createServer((_req, res) => {
    res.writeHead(200, [
      ['content-type', 'text/plain'],
      ['location', '/a'],
      ['location', '/b'],
      ['x-long', 'v'.repeat(4096)],
    ])
    res.end('contract-body')
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  return (server.address() as AddressInfo).port
}

test('shared capped reader settles exactly the CappedResponseBody contract', async () => {
  const wire = new PassThrough()
  const settled = new Promise<CappedResponseBody>((resolve, reject) => {
    let done = false
    readCappedResponseBody({
      wire,
      headers: { 'content-type': 'text/plain' },
      cap: 1024,
      label: 'contract wire',
      isDone: () => done,
      wireComplete: () => true,
      cancelWire: () => wire.destroy(),
      settle: body => {
        done = true
        resolve(body)
      },
      fail: reject,
    })
  })
  wire.end(Buffer.from('reader-body'))
  const body = await settled
  assert.equal(body.body, 'reader-body')
  assert.deepEqual(Object.keys(body).sort(), [...CAPPED_BODY_CONTRACT].sort())
})

test('pinned HTTP/1.1 dial settles no field outside EgressRawHttp1Response (body + HEAD paths)', async t => {
  const port = await loopback(t)
  const lo = { address: '127.0.0.1', family: 4 }
  for (const method of ['GET', 'HEAD']) {
    const res = await egressRawHttp1(new URL(`http://contract.local:${port}/x`), lo, {
      method,
      readBody: true,
      maxBodyBytes: 1024,
      signal: AbortSignal.timeout(4_000),
    })
    assert.equal(res.status, 200)
    if (method === 'GET') assert.equal(res.body, 'contract-body')
    assert.deepEqual(undeclared(res, RAW_HTTP1_CONTRACT), [], `${method} settled undeclared fields`)
  }
})
