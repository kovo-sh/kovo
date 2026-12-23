/**
 * HTTP/1 gateway default capture ceiling = the registered broker body ceiling (4 MiB): a 2–4 MiB response captures
 * whole (`bodyTruncated: false`), and a response past 4 MiB still settles `bodyTruncated: true` (sealed downstream as
 * `x-kovo-truncated`, fail closed). Real 127.0.0.1 HTTP/1.1 server; no explicit `maxBodyBytes`, so the default applies.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import { DEFAULT_MAX_RESPONSE_BYTES } from '../src/server/boundary/egress/gateway-headers.ts'
import { resolveEgressDialFloors } from '../src/server/boundary/egress/gateway-http1.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'

const MIB = 1024 * 1024
const LO = { address: '127.0.0.1', family: 4 } as const

async function servesBytes(t: TestContext, size: number): Promise<string> {
  const body = Buffer.alloc(size, 0x61)
  const server = createServer((_req, res) => {
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-length': String(size),
    })
    res.end(body)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  return String((server.address() as AddressInfo).port)
}

async function fetchDefaultCap(port: string) {
  return egressRawHttp1(new URL(`http://capture.local:${port}/blob`), LO, {
    readBody: true,
    signal: AbortSignal.timeout(10_000),
  })
}

test('default response ceiling is the registered 4 MiB broker body ceiling on both H1 call sites', () => {
  assert.equal(DEFAULT_MAX_RESPONSE_BYTES, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
  assert.equal(DEFAULT_MAX_RESPONSE_BYTES, 4 * MIB)
  assert.equal(resolveEgressDialFloors({}).maxResponseBytes, 4 * MIB)
})

test('a 3 MiB response captures whole under the default ceiling (no false truncation)', async t => {
  const size = 3 * MIB
  const res = await fetchDefaultCap(await servesBytes(t, size))
  assert.equal(res.status, 200)
  assert.equal(res.bodyTruncated, false)
  assert.equal(res.bodyBytes, size)
  assert.equal(res.rawBytes.length, size)
})

test('a response past 4 MiB still settles bodyTruncated at exactly the ceiling (fail closed)', async t => {
  const res = await fetchDefaultCap(await servesBytes(t, 4 * MIB + 64 * 1024))
  assert.equal(res.bodyTruncated, true)
  assert.equal(res.bodyBytes, 4 * MIB)
  assert.equal(res.rawBytes.length, 4 * MIB)
})

test('a body past the ceiling is delivered whole beside its cut capture only when asked for and within the limit', async t => {
  const size = 5 * MIB
  const port = await servesBytes(t, size)
  const read = (wholeBodyMaxBytes: number) =>
    egressRawHttp1(new URL(`http://capture.local:${port}/blob`), LO, {
      readBody: true,
      wholeBodyMaxBytes,
      signal: AbortSignal.timeout(10_000),
    })
  const whole = await read(6 * MIB)
  assert.equal(whole.wholeBytes?.byteLength, size)
  assert.deepEqual([whole.bodyTruncated, whole.rawBytes.length], [true, 4 * MIB])
  // Past the limit too: no whole body, never a longer prefix passed off as one.
  const past = await read(size - 1)
  assert.equal(past.wholeBytes, undefined)
  assert.deepEqual([past.bodyTruncated, past.rawBytes.length], [true, 4 * MIB])
  assert.equal((await fetchDefaultCap(port)).wholeBytes, undefined)
})
