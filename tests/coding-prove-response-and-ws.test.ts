/**
 * C40-W0-A1: structured binary `multipartParts` / canonical `bodyBase64` on the
 * brokered byte transport, and the one `kovo.ws(user, req)` call shape with `messages[]`.
 * Hermetic and pure: no sockets; the byte path is checked through the broker's own body staging.
 */
import { stageOutboundHeaders } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  brokerBodyFields,
  sealWireRequestBody,
} from '../src/server/boundary/transport/broker-wire-body.ts'
import {
  buildMultipartParts,
  canonicalBodyBase64,
  ProveHttpBodyError,
} from '../src/server/verify/coding-prove/prove-http-body.ts'
import {
  normalizeProveWsCall,
  planProveWebsocket,
} from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { BrokerWebsocketRequest } from '../src/server/boundary/transport/broker-ws.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { consoleTextOf } from './helpers/console-notes.ts'
import { multipartWireOf } from './helpers/multipart-wire.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'
import { wsResolver } from './helpers/ws-handle-resolver.ts'
import { valueOf } from './helpers/result-arms.ts'

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80])

test('multipartParts carry non-UTF-8 PNG bytes byte-exact through the broker byte staging', () => {
  const parts = buildMultipartParts([
    { name: 'title', value: 'avatar' },
    { name: 'note', value: 'plain text' },
    { name: 'file', filename: 'a.png', contentType: 'image/png', base64: PNG.toString('base64') },
    { name: 'blob', base64: PNG.toString('base64') },
  ])
  assert.deepEqual(parts[0], { name: 'title', value: 'avatar' })
  assert.deepEqual(parts[1], { name: 'note', value: 'plain text' })
  assert.equal(parts[2]!.contentType, 'image/png')
  assert.equal(parts[3]!.contentType, 'application/octet-stream')
  const headers = stageOutboundHeaders({})
  const staged = sealWireRequestBody(brokerBodyFields({ multipartParts: parts }), null, headers)
  assert.ok(staged.kind === 'bytes', 'binary parts seal as raw bytes')
  assert.ok(staged.wireBytes.includes(PNG), 'PNG magic + high bytes arrive unmodified')
  assert.match(headers['content-type'] ?? '', /^multipart\/form-data; boundary=/)
  // Canonical bodyBase64: whitespace-tolerant input, canonical output, empty fails closed.
  const b64 = PNG.toString('base64')
  assert.equal(canonicalBodyBase64(`${b64.slice(0, 4)}\n${b64.slice(4)}`), b64)
  assert.throws(
    () => canonicalBodyBase64(''),
    (e: unknown) => (e as ProveHttpBodyError).reasonCode === 'invalid_base64',
  )
})

test('multipart filePath keys and ambiguous parts fail closed; an @/path text value is sent verbatim', () => {
  const code = (fn: () => unknown): string => {
    try {
      fn()
    } catch (err) {
      assert.ok(err instanceof ProveHttpBodyError)
      return err.reasonCode
    }
    return 'no_error'
  }
  for (const text of ['@/x', '@./local.bin', '@~/x', '@C:\\x']) {
    assert.deepEqual(buildMultipartParts([{ name: 'f', value: text }]), [
      { name: 'f', value: text },
    ])
    const { bytes } = multipartWireOf([{ name: 'f', value: text }])
    assert.ok(bytes.includes(Buffer.from(`\r\n\r\n${text}\r\n`)), text)
  }
  assert.equal(
    code(() => buildMultipartParts([{ name: 'f', filePath: '/tmp/x' }])),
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
    code(() => buildMultipartParts([{ name: 'f', base64: '%%%' }])),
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
  uncoveredOrigins: new Set<string>(),
}

test('kovo.ws takes (user, req) with messages[]; a KovoUser names its persona by id', () => {
  const bare = { url: '/ws', persona: 'alice' }
  assert.deepEqual(normalizeProveWsCall('alice', { url: '/ws' }), bare)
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
    /kovo\.ws: no role option: open the conversation inside kovo\.probe\(fn\) or kovo\.control\('<slot>', fn\)/,
  )
  const { persona: id, ...req } = two
  assert.deepEqual(normalizeProveWsCall({ id }, req), two)
  const plan = valueOf(
    planProveWebsocket(
      two,
      scope,
      wsResolver(t => t.replace('room-1', 'room-9')),
    ),
  )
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
  bad(() => normalizeProveWsCall('alice', { url: '/ws', messages: 'nope' }))
  bad(() => normalizeProveWsCall('alice', { url: '/ws', headers: ['x'] }))
  bad(() => normalizeProveWsCall(7))
  bad(() => normalizeProveWsCall('alice', { url: '/ws', send: 'x' }))
  // The retired shapes: (persona, url), (persona, url, opts) and a single request object.
  bad(() => normalizeProveWsCall('alice', '/ws'))
  bad(() => normalizeProveWsCall('alice', '/ws', { url: '/other' }))
  bad(() => normalizeProveWsCall({ persona: 'alice', url: '/ws' }))
  // untilFirstNext is a strict boolean option (never coerced).
  bad(() => normalizeProveWsCall('alice', { url: '/ws', untilFirstNext: 'yes' }))
  bad(() => normalizeProveWsCall('alice', { url: '/ws', timeoutMs: Number.POSITIVE_INFINITY }))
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
          requestHeaders: recordedWsHeaders({
            ...req.headers,
            ...(req.originHeader ? { origin: req.originHeader } : {}),
          }),
          connected: true,
          upgradeStatus: 101,
          upgradeHeaders: recordedWsHeaders(),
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
          closeFrameReceived: true,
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

test('live sandbox: kovo.ws(persona, req) dials as that persona and kovo.probe slots its conversation', async () => {
  const wsCalls: { persona: string | null; req: BrokerWebsocketRequest }[] = []
  const { host } = liveHost(wsCalls)
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    script: `
      let r
      await kovo.probe(async () => (r = await kovo.ws('alice', { url: '/ws', subscribeMessage: { op: 'sub' } })))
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

test('live sandbox: kovo.ws / user.fetch call-shape misuse fails closed before any wire write', async () => {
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
      await attempt(k => k.user('alice').fetch('/api', { url: '/other' }))
      await attempt(k => k.user('alice').fetch('POST /api', { method: 'GET' }))
      await attempt(k => k.user('alice').fetch('/api', 'POST'))
      await attempt(k => k.user('alice').fetch('/api', { persona: 'bob' }))
      await attempt(k => k.user('alice').fetch('/api/items/1', { method: 'DELETE' }))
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
    'misuse_unknown_fetch_option',
    'sent',
  ])
  assert.equal(wsCalls.length, 0, 'misused kovo.ws never dials')
  assert.deepEqual(httpSent, ['DELETE /api/items/1'], 'only the well-formed call reaches the wire')
})
