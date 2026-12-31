/**
 * An app cannot forge the broker's cut mark (`x-kovo-truncated`): header ingestion drops it in any case and any number,
 * keeps every other header, and leaves the host's own later stamp and `bodyTruncated` alone.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { egressRawHttp1 } from '../src/server/boundary/egress/gateway.ts'
import {
  cloneNullProtoHeaders,
  parseRawHeadersNullProto,
  responseHeadersFromRawHeaders,
} from '../src/server/boundary/egress/gateway-headers.ts'
import {
  BROKER_CUT_MARK_HEADER,
  carriesBrokerCutMark,
} from '../src/server/core/http/stream-horizon.ts'

const FORGED_RAW = [
  'X-Kovo-Truncated',
  '1',
  'Content-Type',
  'application/json',
  'x-kovo-truncated',
  'true',
  'Set-Cookie',
  'a=1',
  'X-KOVO-TRUNCATED',
  '',
  'Set-Cookie',
  'b=2',
  'X-Kovo-Truncated-By',
  'app',
  'X-Multi',
  'first',
  'x-multi',
  'second',
]

const KEPT = {
  'content-type': 'application/json',
  'set-cookie': ['a=1', 'b=2'],
  'x-kovo-truncated-by': 'app',
  'x-multi': 'first, second',
}

async function appServing(t: TestContext, body: string): Promise<URL> {
  const server = createServer((_req, res) => {
    res.writeHead(200, [
      'X-Kovo-Truncated',
      '1',
      'Content-Type',
      'text/plain',
      'x-KOVO-truncated',
      '1',
    ])
    res.end(body)
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  return new URL(`http://app-a.local:${(server.address() as AddressInfo).port}/`)
}

const fetchRaw = (url: URL, maxBodyBytes: number) =>
  egressRawHttp1(
    url,
    { address: '127.0.0.1', family: 4 },
    { readBody: true, maxBodyBytes, signal: AbortSignal.timeout(10_000) },
  )

test('parseRawHeadersNullProto drops every forged cut mark and keeps the other headers', () => {
  assert.deepEqual({ ...parseRawHeadersNullProto(FORGED_RAW) }, KEPT)
})

test('cloneNullProtoHeaders drops a forged cut mark in any case and keeps the other headers', () => {
  const cloned = cloneNullProtoHeaders({
    'X-Kovo-Truncated': '1',
    'x-kovo-truncated': ['1', '2'],
    ...KEPT,
  })
  assert.deepEqual({ ...cloned }, KEPT)
})

test('responseHeadersFromRawHeaders drops every forged cut mark and keeps the other headers', () => {
  const headers = responseHeadersFromRawHeaders(FORGED_RAW)
  assert.equal(headers.has(BROKER_CUT_MARK_HEADER), false)
  assert.equal(headers.get('content-type'), 'application/json')
  assert.equal(headers.get('x-kovo-truncated-by'), 'app')
  assert.equal(headers.get('x-multi'), 'first, second')
  assert.deepEqual(headers.getSetCookie(), ['a=1', 'b=2'])
})

test('a mark the host stamps after ingestion is kept', () => {
  const stamped = { ...parseRawHeadersNullProto(FORGED_RAW), [BROKER_CUT_MARK_HEADER]: '1' }
  assert.equal(carriesBrokerCutMark(stamped), true)
  assert.deepEqual(stamped, { ...KEPT, [BROKER_CUT_MARK_HEADER]: '1' })

  const fetched = responseHeadersFromRawHeaders(FORGED_RAW)
  fetched.set(BROKER_CUT_MARK_HEADER, '1')
  assert.equal(fetched.get(BROKER_CUT_MARK_HEADER), '1')
})

test('over real HTTP/1.1, a whole response with a forged mark reads as whole', async t => {
  const res = await fetchRaw(await appServing(t, 'whole body'), 1024)
  assert.equal(res.body, 'whole body')
  assert.equal(res.bodyTruncated, false)
  assert.equal(carriesBrokerCutMark(res.headers), false)
  assert.equal(res.headers['content-type'], 'text/plain')
})

test('over real HTTP/1.1, a response the gateway really cut still reads as cut', async t => {
  const res = await fetchRaw(await appServing(t, 'a'.repeat(64)), 16)
  assert.equal(res.bodyTruncated, true)
  assert.equal(carriesBrokerCutMark(res.headers), false)
})
