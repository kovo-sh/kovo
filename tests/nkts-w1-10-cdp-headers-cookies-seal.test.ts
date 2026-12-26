/**
 * CDP headers and associated cookies seal `lossless` only when Chromium reported them whole; any malformed record seals
 * its plane `truncated`, never a shorter lossless one. Driven through the real wire ledger and WebSocket recorder.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  CdpWireLedger,
  decodeCdpHeaderLines,
  type CdpJson,
  type CdpWitnessSession,
} from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import { createCrossSiteWsRecorder } from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import type { ObservedWsHandshake } from '../src/server/boundary/egress/ws-handshake-wire-observer.ts'

const hmac = (v: string) => `hmac(${v})`
const TRUNCATED = { kind: 'truncated' }
const PAGE = { target: 'page', key: 'page' } as unknown as CdpWitnessSession

type Event = readonly [method: string, params: CdpJson]
const ISSUE: Event = [
  'Network.requestWillBeSent',
  {
    frameId: 'F',
    type: 'Fetch',
    request: { url: 'https://app-a.example.test/x', method: 'GET', headers: {} },
  },
]
const ANSWER: Event = [
  'Network.responseReceived',
  { hasExtraInfo: true, response: { status: 200 } },
]
const FAILED: Event = ['Network.loadingFailed', {}]
const FINISHED: Event = ['Network.loadingFinished', {}]
const sent = (params: CdpJson): Event => ['Network.requestWillBeSentExtraInfo', params]
const got = (params: CdpJson): Event => ['Network.responseReceivedExtraInfo', params]

/** The one hop the ledger witnessed for `events` (its delivered body reads `hello`). */
async function hopOf(...events: readonly Event[]) {
  const ledger = new CdpWireLedger('ctx', hmac, () => {})
  const session = { ...PAGE, send: async () => ({ body: 'hello' }) }
  for (const [method, params] of events)
    ledger.onEvent(session, method, { requestId: 'R', ...params })
  await new Promise(resolve => setImmediate(resolve))
  const [hop, ...rest] = ledger.hops()
  assert.ok(hop !== undefined && rest.length === 0)
  return hop
}
const answered = (request: CdpJson, response: CdpJson = { statusCode: 200, headers: {} }) =>
  hopOf(ISSUE, sent(request), got(response), ANSWER, FINISHED)

const cookie = (name: unknown, value: unknown, blockedReasons: unknown = []) => ({
  cookie: { name, value },
  blockedReasons,
})
const MALFORMED_HEADERS: readonly (readonly [string, unknown])[] = [
  ['absent', undefined],
  ['null', null],
  ['a string', 'Cookie: sid=1'],
  ['an array', []],
  ['a numeric value', { Accept: '*/*', 'X-A': 1 }],
  ['a list value', { 'Set-Cookie': ['sid=1'] }],
]

describe('associated cookies', () => {
  test('a whole list seals exactly the attached cookies; blocked ones are reported apart', async () => {
    const hop = await answered({
      headers: {},
      associatedCookies: [cookie('sid', 'a'), cookie('lax', 'b', ['SameSiteLax']), cookie('t', '')],
    })
    assert.equal(hop.exchange.sealed, true)
    assert.deepEqual(hop.exchange.attachedCookies, {
      kind: 'lossless',
      cookies: [
        { name: 'sid', valueHmac: 'hmac(a)' },
        { name: 't', valueHmac: 'hmac()' },
      ],
    })
    assert.deepEqual(hop.blockedCookies, [{ name: 'lax', reasons: ['SameSiteLax'] }])
  })

  test('an empty list proves no cookie rode', async () => {
    const { exchange } = await answered({ headers: {}, associatedCookies: [] })
    assert.deepEqual(exchange.attachedCookies, { kind: 'lossless', cookies: [] })
  })

  for (const [name, associatedCookies] of [
    ['an absent list', undefined],
    ['a non-array list', {}],
    ['a non-object entry', [cookie('sid', 'a'), null]],
    ['an entry without a cookie', [{ blockedReasons: [] }]],
    ['a non-string name', [cookie(1, 'a')]],
    ['a non-string value', [cookie('sid', undefined)]],
    ['a blocked cookie with a non-string value', [cookie('sid', null, ['SameSiteLax'])]],
    ['absent blockedReasons', [{ cookie: { name: 'sid', value: 'a' } }]],
    ['non-array blockedReasons', [cookie('sid', 'a', 'SameSiteLax')]],
  ] as const)
    test(`${name} seals truncated and leaves the headers lossless`, async () => {
      const { exchange } = await answered({ headers: { Accept: '*/*' }, associatedCookies })
      assert.deepEqual(exchange.attachedCookies, TRUNCATED)
      assert.equal(exchange.requestHeaders.kind, 'lossless')
      assert.equal(exchange.requestEntity.kind, 'lossless')
    })
})

describe('CDP headers', () => {
  test('whole records seal every line, credential values HMACed', async () => {
    const { exchange } = await answered(
      { headers: { Cookie: 'sid=a; t=b' }, associatedCookies: [] },
      {
        statusCode: 200,
        headers: { 'Set-Cookie': 'x=1; Path=/\ny=2', 'Content-Type': 'text/html' },
      },
    )
    assert.deepEqual(exchange.requestHeaders, {
      kind: 'lossless',
      lines: [{ name: 'Cookie', value: 'sid=hmac(a); t=hmac(b)' }],
    })
    assert.deepEqual(exchange.responseHeaders, {
      kind: 'lossless',
      lines: [
        { name: 'Set-Cookie', value: 'x=hmac(1); Path=/' },
        { name: 'Set-Cookie', value: 'y=hmac(2)' },
        { name: 'Content-Type', value: 'text/html' },
      ],
    })
    assert.deepEqual(exchange.responseEntity, {
      kind: 'lossless',
      mediaType: 'text/html',
      text: 'hello',
    })
  })

  test('a proxy-hop field is no part of the wire, whatever its value', () => {
    assert.deepEqual(decodeCdpHeaderLines({ 'Proxy-Authorization': 1, Accept: '*/*' }, hmac), {
      kind: 'lossless',
      lines: [{ name: 'Accept', value: '*/*' }],
    })
  })

  for (const [name, headers] of MALFORMED_HEADERS) {
    test(`request headers: ${name} seals truncated`, async () => {
      const { exchange } = await answered({ headers, associatedCookies: [] })
      assert.deepEqual(exchange.requestHeaders, TRUNCATED)
      assert.equal(exchange.responseHeaders.kind, 'lossless')
      assert.equal(exchange.attachedCookies.kind, 'lossless')
    })

    test(`response headers: ${name} seals truncated, its body's media type unknown`, async () => {
      const { exchange } = await answered(
        { headers: {}, associatedCookies: [] },
        { statusCode: 200, headers },
      )
      assert.deepEqual(exchange.responseHeaders, TRUNCATED)
      assert.deepEqual(exchange.responseEntity, TRUNCATED)
      assert.equal(exchange.requestHeaders.kind, 'lossless')
      assert.equal(exchange.requestEntity.kind, 'lossless')
    })
  }

  test('a sent request with a malformed record never looks refused before dispatch', async () => {
    const refused = (await hopOf(ISSUE, FAILED)).exchange
    assert.equal(refused.requestEntity.kind, 'lossless')
    const unreadRequest = await hopOf(ISSUE, sent({ associatedCookies: [] }), FAILED)
    const unreadResponse = await hopOf(ISSUE, got({}), FAILED)
    for (const { exchange } of [unreadRequest, unreadResponse]) {
      assert.equal(exchange.status, 0)
      assert.deepEqual(exchange.requestHeaders, TRUNCATED)
      assert.deepEqual(exchange.responseHeaders, TRUNCATED)
      assert.deepEqual(exchange.requestEntity, TRUNCATED)
    }
  })
})

describe('WebSocket handshake headers', () => {
  const KEY = { 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==' }
  const WIRE: ObservedWsHandshake = {
    cookies: { kind: 'lossless', cookies: [{ name: 'sid', valueHmac: 'hmac(wire)' }] },
    response: { kind: 'answered', status: 101 },
  }
  /** The settled socket of one verified upgrade whose request header sets were reported as given. */
  const upgraded = (send: unknown, wire: CdpJson, observed: ObservedWsHandshake | null = null) => {
    const recorder = createCrossSiteWsRecorder({
      browserContextId: 'ctx',
      hmac,
      decodeHeaders: raw => decodeCdpHeaderLines(raw, hmac),
      hostNow: () => 1,
      lookupWsHandshake: () => observed,
    })
    const ingest = (event: string, params: CdpJson) =>
      recorder.ingest(event, { requestId: 'w', ...params }, { origin: 'https://xs.example.test' })
    ingest('Network.webSocketCreated', { url: 'wss://app-a.example.test/live' })
    ingest('Network.webSocketWillSendHandshakeRequest', { request: { headers: send } })
    ingest('Network.webSocketHandshakeResponseReceived', {
      response: {
        status: 101,
        headers: { 'Sec-WebSocket-Accept': 's3pPLMBiTxaQ9kYGzzhZRbK+xOo=' },
        ...wire,
      },
    })
    const [only] = recorder.webSockets()
    assert.ok(only?.kind === 'settled')
    return only.capture
  }

  test('a whole set seals its lines and cookies, wire set or send set alike', () => {
    const headers = { ...KEY, Cookie: 'sid=a' }
    for (const capture of [upgraded(headers, {}), upgraded({}, { requestHeaders: headers })]) {
      assert.deepEqual(capture.handshakeHeaders, {
        kind: 'lossless',
        lines: [
          { name: 'Sec-WebSocket-Key', value: KEY['Sec-WebSocket-Key'] },
          { name: 'Cookie', value: 'sid=hmac(a)' },
        ],
      })
      assert.deepEqual(capture.attachedCookies, {
        kind: 'lossless',
        cookies: [{ name: 'sid', valueHmac: 'hmac(a)' }],
      })
    }
  })

  for (const [name, headers] of MALFORMED_HEADERS)
    test(`send headers: ${name} seals both planes truncated`, () => {
      const capture = upgraded(headers, {})
      assert.deepEqual(capture.handshakeHeaders, TRUNCATED)
      assert.deepEqual(capture.attachedCookies, TRUNCATED)
    })

  test('a malformed wire set is not replaced by the send set', () => {
    assert.deepEqual(upgraded(KEY, { requestHeaders: null }).handshakeHeaders, TRUNCATED)
  })

  test("a malformed set's Cookie line is not trusted; the proxy's own wire record still is", () => {
    const partial = { ...KEY, Cookie: 'sid=a', cookie: 1 }
    assert.deepEqual(upgraded(partial, {}).attachedCookies, TRUNCATED)
    assert.deepEqual(upgraded(partial, {}, WIRE).attachedCookies, WIRE.cookies)
  })
})
