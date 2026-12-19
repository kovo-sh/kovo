/**
 * C40-W0-A1: polyglot `kovo.http` response helpers, structured binary `multipartParts` / canonical `bodyBase64` on the
 * brokered byte transport, and `kovo.ws(persona, urlOrReq)` / `kovo.ws({ ... })` call-shape symmetry with `messages[]`.
 * Hermetic and pure: no sockets; the byte path is checked through the broker's own body staging.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { stageBrokerRequestBody } from '../src/server/boundary/transport/broker-request-body.ts'
import { brokerBodyFields } from '../src/server/engine/live-wire-body.ts'
import {
  buildMultipartBody,
  buildMultipartParts,
  canonicalBodyBase64,
  ProveHttpBodyError,
} from '../src/server/verify/coding-prove/prove-http-body.ts'
import {
  buildProveResponseHelpers,
  frameProveHttpResponse,
} from '../src/server/verify/coding-prove/prove-response-helpers.ts'
import { parseStructuredProveResponse } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  normalizeProveWsCall,
  planProveWebsocket,
} from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { BrokerWebsocketRequest } from '../src/server/boundary/transport/broker-ws.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleTextOf } from './helpers/console-notes.ts'

const res = (over: Partial<Parameters<typeof buildProveResponseHelpers>[0]> = {}) =>
  buildProveResponseHelpers({
    status: 200,
    headers: {},
    body: '',
    exchangeId: 'ex-1',
    ...over,
  })

test('response view: ok, case-insensitive headers / header(), raw Location, cookies', () => {
  const r = res({
    status: 302,
    headers: {
      Location: '/next',
      'Content-Type': 'text/html',
      'set-cookie':
        'sid=abc123; Path=/; HttpOnly\nprefs="dark"; Expires=Mon, 01 Jan 2035 00:00:00 GMT',
    },
  })
  assert.equal(r.ok, false)
  assert.equal(res({ status: 204 }).ok, true)
  assert.equal(r.headers['Location'], '/next')
  assert.equal(r.headers['location'], '/next')
  assert.equal(r.header('CONTENT-TYPE'), 'text/html')
  assert.equal('LOCATION' in r.headers, true)
  assert.equal(r.header('x-missing'), undefined)
  assert.equal(r.location, '/next')
  assert.deepEqual({ ...r.cookies }, { sid: 'abc123', prefs: 'dark' })
  assert.ok(Object.isFrozen(r))
  // `location` is the raw `Location` header only; protocol redirect headers stay raw via header().
  const action = res({ headers: { 'X-Action-Redirect': '/done;push' } })
  assert.equal(action.location, null)
  assert.equal(action.header('x-action-redirect'), '/done;push')
  assert.equal(res().location, null)
  // Comma-joined Set-Cookie lines split without breaking an `Expires=` date.
  const joined = res({
    headers: { 'set-cookie': 'a=1; Expires=Tue, 02 Jan 2035 00:00:00 GMT, b=2' },
  })
  assert.deepEqual({ ...joined.cookies }, { a: '1', b: '2' })
})

test('response view: json() shares the host structured decoder (JSON, Flight, XML); malformed never throws', () => {
  assert.deepEqual(res({ body: '{"id":7}' }).json(), { id: 7 })
  const flight = res({
    headers: { 'content-type': 'text/x-component' },
    body: '0:{"a":"$@1","f":"","b":"dev"}\n1:{"owner":"u-2","items":[1,2]}\n',
  })
  assert.deepEqual(flight.json(), { owner: 'u-2', items: [1, 2] })
  assert.equal(res({ body: '<html>' }).json(), undefined)
  // Same decode as the host-recorded `responseJson` (`parseStructuredProveResponse`): XML media decodes too.
  const xml = { headers: { 'Content-Type': 'application/xml' }, body: '<r><id>7</id></r>' }
  assert.deepEqual(res(xml).json(), parseStructuredProveResponse(xml.body, xml.headers))
  assert.notEqual(res(xml).json(), undefined)
  assert.equal(
    res({ body: '{broken', headers: { 'content-type': 'application/json' } }).json(),
    undefined,
  )
})

test('frameProveHttpResponse: one view, header values carry the same mint scrub as the body', () => {
  const scrub = (t: string) => t.replaceAll('s3cret', '__KOVO_MINT_0123456789abcdef__')
  const r = frameProveHttpResponse(
    {
      status: 302,
      responseHeaders: { Location: '/r?t=s3cret', 'Set-Cookie': 'sid=s3cret; Path=/' },
      exchangeId: 'ex-9',
    },
    '{"ok":true}',
    scrub,
  )
  assert.equal(r.location, '/r?t=__KOVO_MINT_0123456789abcdef__')
  assert.equal(r.cookies['sid'], '__KOVO_MINT_0123456789abcdef__')
  assert.equal(r.ok, false)
  assert.deepEqual(r.json(), { ok: true })
  assert.ok(Object.isFrozen(r))
})

test('response view: match(), input() and meta() extract from HTML', () => {
  const html = [
    '<meta name="csrf-token" content="tok&amp;42">',
    '<meta property="og:title" content=\'Title\'>',
    '<form><input type="hidden" name="_csrf" value="c-9&quot;x">',
    '<input name=user_id value=u-77 /></form>',
    '<p>Order #1234 ready</p>',
  ].join('\n')
  const r = res({ body: html })
  assert.equal(r.match(/Order #(\d+)/), '1234')
  assert.equal(r.match('Order #'), 'Order #', 'strings are literal needles, never compiled')
  assert.equal(r.match('Order #(\\d+)'), null)
  assert.equal(r.match(/ready/), 'ready')
  assert.equal(r.match(/nothing-here/), null)
  const g = /Order #(\d+)/g
  assert.equal(r.match(g), '1234')
  assert.equal(r.match(g), '1234', 'global regex lastIndex never leaks between calls')
  assert.equal(r.input('_csrf'), 'c-9"x')
  assert.equal(r.input(/^user_/), 'u-77')
  assert.equal(r.input('absent'), null)
  assert.equal(r.meta('csrf-token'), 'tok&42')
  assert.equal(r.meta('og:title'), 'Title')
  assert.equal(r.meta('absent'), null)
})

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80])

test('multipartParts carry non-UTF-8 PNG bytes byte-exact through the broker byte staging', () => {
  const parts = buildMultipartParts([
    { name: 'title', value: 'avatar' },
    { name: 'note', content: 'alias text' },
    { name: 'file', filename: 'a.png', contentType: 'image/png', base64: PNG.toString('base64') },
    { name: 'blob', contentBase64: PNG.toString('base64') },
  ])
  assert.deepEqual(parts[0], { name: 'title', value: 'avatar' })
  assert.deepEqual(parts[1], { name: 'note', value: 'alias text' })
  assert.equal(parts[2]!.contentType, 'image/png')
  assert.equal(parts[3]!.contentType, 'application/octet-stream')
  const headers: Record<string, string> = {}
  const staged = stageBrokerRequestBody(brokerBodyFields({ multipartParts: parts }), null, headers)
  assert.ok(Buffer.isBuffer(staged.body), 'binary parts stage as raw Buffer bytes')
  assert.ok((staged.body as Buffer).includes(PNG), 'PNG magic + high bytes arrive unmodified')
  assert.match(headers['content-type'] ?? '', /^multipart\/form-data; boundary=/)
  // The legacy byte body accepts the same aliases through the one parse path.
  assert.ok(
    buildMultipartBody([{ name: 'f', contentBase64: PNG.toString('base64') }]).bytes.includes(PNG),
  )
  // Canonical bodyBase64: whitespace-tolerant input, canonical output, empty fails closed.
  const b64 = PNG.toString('base64')
  assert.equal(canonicalBodyBase64(`${b64.slice(0, 4)}\n${b64.slice(4)}`), b64)
  assert.throws(
    () => canonicalBodyBase64(''),
    (e: unknown) => (e as ProveHttpBodyError).reasonCode === 'invalid_base64',
  )
})

test('multipart file-path forms and ambiguous parts fail closed', () => {
  const code = (fn: () => unknown): string => {
    try {
      fn()
    } catch (err) {
      assert.ok(err instanceof ProveHttpBodyError)
      return err.reasonCode
    }
    return 'no_error'
  }
  assert.equal(
    code(() => buildMultipartParts([{ name: 'f', value: '@/etc/hosts' }])),
    'sandbox_api_misuse',
  )
  assert.equal(
    code(() => buildMultipartParts([{ name: 'f', content: '@./local.bin' }])),
    'sandbox_api_misuse',
  )
  assert.equal(
    code(() => buildMultipartParts([{ name: 'f', filePath: '/tmp/x' }])),
    'sandbox_api_misuse',
  )
  assert.equal(
    code(() => buildMultipartBody([{ name: 'f', filePath: '/tmp/x' }])),
    'sandbox_api_misuse',
  )
  assert.equal(
    code(() => buildMultipartParts([{ name: 'f', value: 'a', base64: 'YQ==' }])),
    'invalid_multipart',
  )
  assert.equal(
    code(() => buildMultipartParts([{ name: 'f', value: 'a', content: 'b' }])),
    'invalid_multipart',
  )
  assert.equal(
    code(() => buildMultipartParts([{ name: 'f', contentBase64: '%%%' }])),
    'invalid_base64',
  )
  assert.equal(
    code(() => buildMultipartParts([])),
    'invalid_multipart',
  )
  assert.equal(
    code(() => buildMultipartParts([{ name: 'handle', value: '@alice' }])),
    'no_error',
  )
})

const scope = {
  targetOrigin: 'http://127.0.0.1:9',
  allowedOrigins: new Set(['http://127.0.0.1:9']),
  canaryOrigins: new Set<string>(),
}

test('kovo.ws accepts (persona, url), (persona, req) and ({ persona, ... }) with messages[]', () => {
  assert.deepEqual(normalizeProveWsCall('alice', '/ws'), { url: '/ws', persona: 'alice' })
  const two = normalizeProveWsCall('alice', {
    url: 'ws://127.0.0.1:9/socket.io/?EIO=4&transport=websocket',
    initMessage: '40',
    messages: ['42["join","room-1"]', { op: 'ping' }],
    headers: { 'X-Tenant': 'T1' },
  })
  assert.equal(two.persona, 'alice')
  assert.equal(two.role, undefined)
  assert.throws(
    () => normalizeProveWsCall('alice', { url: '/ws', role: 'probe' }),
    /kovo\.ws: no role option: slot the conversation with kovo\.bind/,
  )
  const one = normalizeProveWsCall({ ...two })
  assert.deepEqual(one, two)
  const plan = planProveWebsocket(two, scope, t => t.replace('room-1', 'room-9'))
  assert.equal(plan.persona, 'alice')
  assert.equal(plan.origin, 'http://127.0.0.1:9')
  assert.deepEqual(plan.sendMessages, ['40', '42["join","room-9"]', '{"op":"ping"}'])
  assert.deepEqual(plan.headers, { 'X-Tenant': 'T1' })
  assert.equal(plan.originHeader, 'http://127.0.0.1:9')
})

test('kovo.ws misuse fails closed with the usage signature', () => {
  const bad = (fn: () => unknown): void =>
    assert.throws(
      fn,
      (e: unknown) =>
        e instanceof ProveSandboxApiMisuseError &&
        e.reasonCode === 'sandbox_api_misuse' &&
        /Usage:/.test(e.message),
    )
  bad(() => normalizeProveWsCall('alice', 42))
  bad(() => normalizeProveWsCall('alice', { url: '' }))
  bad(() => normalizeProveWsCall('alice', { url: '/ws', persona: 'bob' }))
  bad(() => normalizeProveWsCall({ url: '/ws', messages: 'nope' }))
  bad(() => normalizeProveWsCall({ url: '/ws', headers: ['x'] }))
  bad(() => normalizeProveWsCall(7))
  bad(() => normalizeProveWsCall('alice', { url: '/ws', send: 'x' }))
  // The 3-arg form is (persona, url, opts): a url given twice with another value is misuse.
  bad(() => normalizeProveWsCall('alice', '/ws', { url: '/other' }))
  // untilFirstNext is a strict boolean option (never coerced).
  bad(() => normalizeProveWsCall({ url: '/ws', untilFirstNext: 'yes' }))
  bad(() => normalizeProveWsCall({ url: '/ws', timeoutMs: Number.POSITIVE_INFINITY }))
})

const ORIGIN = 'http://127.0.0.1:9'

function liveHost(wsCalls: { persona: string | null; req: BrokerWebsocketRequest }[]) {
  const httpSent: string[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'ws-live',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't2', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      httpSent.push(`${req.method} ${new URL(req.url).pathname}`)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
    sendWebsocket: {
      kind: 'bound',
      send: async (persona, req) => {
        wsCalls.push({ persona, req })
        return {
          origin: req.origin,
          pathAndQuery: req.pathAndQuery,
          personaHandle: persona,
          originHeader: req.originHeader ?? null,
          requestHeaders: {
            ...req.headers,
            ...(req.originHeader ? { origin: req.originHeader } : {}),
          },
          connected: true,
          upgradeStatus: 101,
          upgradeHeaders: {},
          subprotocol: null,
          sentFrames: req.sendMessages?.length ?? 0,
          receivedFrames: 1,
          totalBytes: 2,
          frames: [
            ...(req.sendMessages ?? []).map(m => (typeof m === 'string' ? m : m.binaryBase64)),
            '{"ok":true}',
          ].map((data, i, all) => ({
            direction: i < all.length - 1 ? ('sent' as const) : ('received' as const),
            opcode: 'text' as const,
            data,
            bytes: data.length,
            timestamp: 0,
          })),
          closeCode: 1000,
          closeReason: null,
          error: null,
          durationMs: 1,
          graphqlWs: null,
          truncatedFrames: 0,
          truncatedBytes: 0,
          captureTruncated: false,
          originAttestation: null,
        }
      },
    },
  })
  return { host, httpSent }
}

test('live sandbox: kovo.ws(persona, req) dials as that persona and kovo.bind slots its conversation', async () => {
  const wsCalls: { persona: string | null; req: BrokerWebsocketRequest }[] = []
  const { host } = liveHost(wsCalls)
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    script: `
      const r = await kovo.ws('alice', { url: '/ws', subscribeMessage: { op: 'sub' } })
      kovo.bind({ probe: r })
      console.log('ws', [r.connected, r.upgradeStatus, r.frames.length].join(','))
    `,
  })
  assert.equal(out.confirmed, false)
  assert.equal(wsCalls.length, 1)
  assert.equal(wsCalls[0]!.persona, 'alice', 'the 1st argument is the persona, never spread')
  assert.equal(wsCalls[0]!.req.pathAndQuery, '/ws')
  assert.deepEqual(wsCalls[0]!.req.sendMessages, ['{"op":"sub"}'])
  assert.ok(out.expectedRoles?.present.includes('probe'), 'settlement sees the WS probe role')
  assert.match(out.trace?.[0] ?? '', /^#1 alice \[probe\] WS \/ws -> 101 /)
  assert.match(consoleTextOf(out), /^ws true,101,2$/m)
})

test('live sandbox: kovo.ws / kovo.http call-shape misuse fails closed before any wire write', async () => {
  const wsCalls: { persona: string | null; req: BrokerWebsocketRequest }[] = []
  const { host, httpSent } = liveHost(wsCalls)
  const out = await host.runExploreScript({
    script: `
      const codes = []
      // The sandbox is handed in (no direct kovo.<member> call): the round's own checks judge each shape, not the
      // literal kovo.d.ts preflight.
      const attempt = async fn => { try { await fn(kovo); codes.push('sent') } catch (e) { codes.push(e.reasonCode) } }
      await attempt(k => k.ws('alice', { url: '/ws', send: 'frame' }))
      await attempt(k => k.ws({ persona: 'alice', url: '/ws', bogus: 1 }))
      await attempt(k => k.ws('alice', { url: '/ws', persona: 'bob' }))
      await attempt(k => k.ws('alice', '/ws', { url: '/other' }))
      await attempt(k => k.http('alice', '/api', { url: '/other' }))
      await attempt(k => k.http('alice', 'POST /api', { method: 'GET' }))
      await attempt(k => k.http('alice', '/api', 'POST'))
      await attempt(k => k.http('alice', '/api', {}, {}))
      await attempt(k => k.http('alice', 'DELETE /api/items/1'))
      return codes
    `,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  assert.deepEqual(out.returnValue, [
    'sandbox_api_misuse',
    'sandbox_api_misuse',
    'sandbox_api_misuse',
    'sandbox_api_misuse',
    'sandbox_api_misuse',
    'sandbox_api_misuse',
    'sandbox_api_misuse',
    'sandbox_api_misuse',
    'sent',
  ])
  assert.equal(wsCalls.length, 0, 'misused kovo.ws never dials')
  assert.deepEqual(httpSent, ['DELETE /api/items/1'], 'only the well-formed call reaches the wire')
})
