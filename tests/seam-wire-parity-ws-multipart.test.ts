/**
 * Live seam wire parity over a real `RequestBroker` + loopback target, driven through the production
 * `createV9BrokerTransport` -> `recordV9Exchange` path:
 *   - the agent `EngineHttpResponse` keeps target-returned tokens (Set-Cookie, hidden-form CSRF, JWT, reset token)
 *     readable while Kovo's broker-injected persona secret is exact-scrubbed; the persisted broker exchange keeps the
 *     heuristic redaction;
 *   - in-memory binary `bodyBase64` and `multipartParts` reach the wire byte-identical (non-UTF-8 PNG signature);
 *   - distinct `session` keys isolate cookie jars across prove rounds while GET -> POST inside a round shares one.
 *
 * Defensive QA verification only: every exchange is a benign loopback request against a host-owned fixture.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test, type TestContext } from 'node:test'
import { decodeRecordedBody } from '../src/server/core/http/body-observation.ts'
import type { V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import type { EngineHttpResponse } from '../src/server/engine/engine-contracts.ts'
import { readRawCapture } from '../src/server/engine/engine-contracts.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA_SECRET = 'pk_persona_7f3a9c2e1b5d4e6f8a0b'
const TARGET_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTQyIn0.c2lnbmF0dXJlLWJ5dGVz'
const PNG = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0xff, 0xfe, 0x80, 0xc3,
])

const received: Array<{ path: string; contentType: string; body: Buffer }> = []

function send(
  res: ServerResponse,
  status: number,
  body: string,
  headers: Record<string, string> = {},
) {
  res.writeHead(status, { 'content-type': 'application/json', ...headers })
  res.end(body)
}

function handle(req: IncomingMessage, res: ServerResponse, body: Buffer): void {
  const url = new URL(req.url ?? '/', 'http://fixture.local')
  const auth = String(req.headers.authorization ?? '')
  const cookie = String(req.headers.cookie ?? '')
  received.push({
    path: url.pathname,
    contentType: String(req.headers['content-type'] ?? ''),
    body,
  })
  if (url.pathname === '/form') {
    res.writeHead(200, {
      'content-type': 'text/html',
      'set-cookie': 'app_csrf=abc123; Path=/',
      'x-echo-auth': auth,
    })
    res.end(`<form><input name="csrf_token" value="tok_live_9988"></form><p>${auth}</p>`)
    return
  }
  if (url.pathname === '/tokens') {
    return send(res, 200, JSON.stringify({ jwt: TARGET_JWT, resetToken: 'rst_1', echo: auth }))
  }
  if (url.pathname === '/set') {
    const v = url.searchParams.get('v') ?? 'none'
    return send(res, 200, '{"ok":true}', { 'set-cookie': `round=${v}; Path=/` })
  }
  if (url.pathname === '/whoami') return send(res, 200, JSON.stringify({ cookie }))
  if (url.pathname === '/upload') return send(res, 201, '{"stored":true}')
  send(res, 404, '{}')
}

let origin = ''
const server = createServer((req, res) => {
  const chunks: Buffer[] = []
  req.on('data', c => chunks.push(c as Buffer))
  req.on('end', () => handle(req, res, Buffer.concat(chunks)))
})

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(resolve => server.close(() => resolve())))

/**
 * `renewed`: the account signs in anew after the run opened, so its token is not among the secrets the run was opened with.
 */
function harness(t: TestContext, credential: 'bearer' | 'renewed' = 'bearer') {
  const signedIn = (token: string) => ({
    cookies: [],
    headers: { Authorization: `Bearer ${token}` },
  })
  const run = realGrant(t, {
    ...{ origins: [origin], maxRpsPerOrigin: 300 },
    personas: [
      {
        ...{ handle: 'member', tenantRef: 'ws-7' },
        ...(credential === 'bearer'
          ? { authKind: 'bearer', secret: PERSONA_SECRET }
          : { authKind: 'login', signedIn: signedIn('pk_persona_before_the_renewal') }),
      },
    ],
  })
  if (credential === 'renewed') {
    run.signInAgain('member', signedIn(PERSONA_SECRET))
    run.broker.setMintIsolatedSession(async () =>
      mintedLogin({ headers: { Authorization: `Bearer ${PERSONA_SECRET}` } }),
    )
  }
  const { exchangeRecorder } = run.graph
  type Recorded = Parameters<typeof exchangeRecorder.record>[0]
  /** What the broker handed the run's recorder, before the recorder masks anything itself. */
  const persisted: Recorded['exchange'][] = []
  const egress = {
    ...realEgressContext(run),
    host: {
      ...run.graph,
      exchangeRecorder: {
        record: (input: Recorded) => {
          persisted.push(input.exchange)
          return exchangeRecorder.record(input)
        },
      },
    },
  }
  const transport = answering(createV9BrokerTransport(egress))
  const call = (
    req: Partial<V9EngineHttpRequest> & { path: string },
  ): Promise<EngineHttpResponse> =>
    transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method: 'GET',
      headers: {},
      principalId: 'member',
      ...req,
    })
  return { call, events: run.stored.events, persisted, factLog: egress.factLog }
}

for (const [credential, whose] of [
  ['bearer', ''],
  ['renewed', ', of a login renewed during the run'],
] as const)
  describe(`exact-value live wire scrubbing keeps target tokens readable${whose}`, () => {
    test('Set-Cookie, hidden CSRF input and echoed persona bearer: only the persona secret is scrubbed', async t => {
      const h = harness(t, credential)
      const res = await h.call({ path: '/form', session: 'explore:1' })
      assert.equal(res.status, 200)
      assert.ok(res.bodyText?.includes('value="tok_live_9988"'), 'hidden CSRF input readable')
      assert.ok(
        res.headers?.['set-cookie']?.includes('app_csrf=abc123'),
        'target Set-Cookie readable',
      )
      assert.ok(!res.bodyText?.includes(PERSONA_SECRET), 'persona secret scrubbed from body')
      assert.ok(
        !JSON.stringify(res.headers).includes(PERSONA_SECRET),
        'persona secret scrubbed from headers',
      )
      // The raw capture stays host-only: it still carries the pre-scrub bytes for host sealing.
      assert.ok(readRawCapture(res)?.body.includes(PERSONA_SECRET))
      // Persisted broker exchange keeps the broker's redaction (never the persona secret).
      assert.ok(!h.persisted.at(-1)!.body.includes(PERSONA_SECRET))
    })

    test('JSON JWT + reset token stay readable for the agent; the persisted exchange stays heuristic-redacted', async t => {
      const h = harness(t, credential)
      const res = await h.call({ path: '/tokens' })
      const parsed = JSON.parse(res.bodyText ?? '{}') as Record<string, string>
      assert.equal(parsed.jwt, TARGET_JWT)
      assert.equal(parsed.resetToken, 'rst_1')
      assert.ok(!parsed.echo?.includes(PERSONA_SECRET), 'echoed persona bearer scrubbed')
      assert.ok(
        !h.persisted.at(-1)!.body.includes(TARGET_JWT),
        'persisted body keeps heuristic JWT redaction',
      )
    })
  })

describe('in-memory binary bodies reach the wire byte-identical', () => {
  test('bodyBase64 PNG signature is sent verbatim as raw bytes and recorded only as a digest', async t => {
    const h = harness(t)
    const res = await h.call({
      method: 'POST',
      path: '/upload',
      headers: { 'content-type': 'image/png' },
      bodyBase64: PNG.toString('base64'),
    })
    assert.equal(res.status, 201)
    const got = received.filter(r => r.path === '/upload').at(-1)!
    assert.equal(Buffer.compare(got.body, PNG), 0)
    assert.equal(got.contentType, 'image/png')
    const telemetry = h.events('verify.transport.binary_multipart_sent')[0]
    assert.equal(telemetry?.detail.bodyKind, 'raw')
    assert.equal(telemetry?.detail.binaryBytes, PNG.byteLength)
    const recorded = h.factLog.orderedExchanges().at(-1)!.rawRequestBody ?? ''
    const obs = decodeRecordedBody(recorded)
    assert.equal(obs.kind, 'digest')
    assert.equal(obs.kind === 'digest' && obs.bytes, 16)
  })

  test('multipartParts binary part is sent as raw Buffer bytes beside a text part', async t => {
    const h = harness(t)
    await h.call({
      method: 'POST',
      path: '/upload',
      multipartParts: [
        { name: 'title', value: 'avatar' },
        {
          name: 'file',
          filename: 'a.png',
          contentType: 'image/png',
          contentBase64: PNG.toString('base64'),
        },
      ],
    })
    const got = received.filter(r => r.path === '/upload').at(-1)!
    assert.match(got.contentType, /^multipart\/form-data; boundary=/)
    const head = got.body.indexOf('filename="a.png"')
    assert.ok(head > 0)
    const start = got.body.indexOf('\r\n\r\n', head) + 4
    assert.equal(Buffer.compare(got.body.subarray(start, start + PNG.length), PNG), 0)
    assert.ok(got.body.includes('avatar'))
    const telemetry = h.events('verify.transport.binary_multipart_sent')[0]
    assert.equal(telemetry?.detail.bodyKind, 'multipart')
    assert.equal(telemetry?.detail.binaryPartCount, 1)
    assert.ok(
      !(h.factLog.orderedExchanges().at(-1)!.rawRequestBody ?? '').includes(PNG.toString('latin1')),
    )
  })

  test('conflicting body shapes fail closed before any egress', async t => {
    const h = harness(t)
    const before = received.length
    await assert.rejects(
      h.call({ method: 'POST', path: '/upload', body: 'x', bodyBase64: PNG.toString('base64') }),
      /mutually exclusive/,
    )
    await assert.rejects(
      h.call({ method: 'POST', path: '/upload', bodyBase64: 'not*base64' }),
      /canonical non-empty base64/,
    )
    assert.equal(received.length, before)
  })
})

describe('round-isolated session jars', () => {
  test('GET Set-Cookie rides the same-round POST; distinct rounds never share cookies', async t => {
    const h = harness(t)
    const cookieOf = (r: EngineHttpResponse) =>
      (JSON.parse(r.bodyText ?? '{}') as { cookie: string }).cookie
    await h.call({ path: '/set?v=r1', session: 'prove:round-1' })
    const r1Post = await h.call({
      method: 'POST',
      path: '/whoami',
      body: '{}',
      session: 'prove:round-1',
    })
    assert.match(cookieOf(r1Post), /round=r1/)

    const r2Fresh = await h.call({ path: '/whoami', session: 'prove:round-2' })
    assert.doesNotMatch(cookieOf(r2Fresh), /round=/)
    await h.call({ path: '/set?v=r2', session: 'prove:round-2' })
    const r2Post = await h.call({
      method: 'POST',
      path: '/whoami',
      body: '{}',
      session: 'prove:round-2',
    })
    assert.match(cookieOf(r2Post), /round=r2/)
    assert.doesNotMatch(cookieOf(r2Post), /round=r1/)

    const r1Again = await h.call({ path: '/whoami', session: 'prove:round-1' })
    assert.match(cookieOf(r1Again), /round=r1/)
    assert.doesNotMatch(cookieOf(r1Again), /round=r2/)
  })
})
