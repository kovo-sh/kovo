/**
 * Hermetic loopback tests for the unified `kovo-run` primitive on `CodingProveHost`:
 *   1. explore mode (1 round, never settles): 1-liner expression value, statement scripts, structured exchanges;
 *   2. buffered `console.*` keeps target-returned tokens readable (no pattern redaction) while broker custody still
 *      scrubs exact-value echoes of Kovo's injected persona credentials (real `createSeamScanRuntime` broker path),
 *      and rejected proof rounds carry Round 1's console lines + notes in the verdict hint;
 *   3. line-numbered compile / runtime errors (wrapper offset), timeout with partial output + deferred cleanup;
 *   4. broker refusals are catchable script errors with a structured `reasonCode`;
 *   5. in-memory `multipart` / `bodyBase64` bodies arrive byte-exact; non-UTF-8 / oversized bodies fail closed;
 *   6. the production seam's brokered WebSocket port (`createV9BrokerWebSocketTransport`) serves `kovo.ws` through
 *      the real `RequestBroker`, records the conversation into `HostFactLog`, and refuses unconfigured personas.
 */
import { stageOutboundHeaders } from '../src/server/boundary/transport/broker-types.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { stripNamedSecrets } from '../src/server/engine/exchange-custody-helpers.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  createV9BrokerWebSocketTransport,
  type V9EgressCtx,
} from '../src/server/engine/live-egress.ts'
import { ORIGIN_QUIESCE_HOLD_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { withEnv } from './helpers/with-env.ts'
import { bodyDigestOf } from '../src/server/verify/coding-prove/prove-http-body.ts'
import { proveWireBodyTranscript } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import { sealedBodyOf } from './helpers/multipart-wire.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const BEARER = 'tok-bearer-run-7f3a9c2e51'
// Target-returned values the agent MUST be able to read (synthetic fixture strings).
const TARGET_JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LTEifQ.c2lnbmF0dXJlLWZpeHR1cmU'
const TARGET_CSRF = 'csrf-fixture-4b1d7e'
const TARGET_API_KEY = 'sk_fixture_live_0a9b8c7d6e5f'
const TARGET_SIGNED_URL = 'https://cdn.example.test/f.bin?X-Sig=fixture-sig-77&Expires=1'

interface Upload {
  readonly path: string
  readonly contentType: string
  readonly sha256: string
  readonly bytes: number
  readonly raw: Buffer
}

interface Loopback {
  readonly origin: string
  readonly uploads: Upload[]
  readonly deletes: string[]
  close(): Promise<void>
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  return Buffer.concat(chunks)
}

async function startHttpLoopback(t: TestContext): Promise<Loopback> {
  const uploads: Upload[] = []
  const deletes: string[] = []
  const sockets = new Set<Socket>()
  const json = (res: ServerResponse, status: number, value: unknown): void => {
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
  }
  const server = createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const raw = await readBody(req)
      if (req.method === 'DELETE') {
        deletes.push(url.pathname)
        return void res.writeHead(204).end()
      }
      if (url.pathname === '/api/health') return json(res, 200, { ok: true, service: 'loopback' })
      if (url.pathname === '/api/session') {
        return json(res, 200, {
          csrf: TARGET_CSRF,
          token: TARGET_JWT,
          apiKey: TARGET_API_KEY,
          download: TARGET_SIGNED_URL,
          // An exact echo of the caller's credential (what broker custody must scrub).
          echoedAuth: req.headers.authorization ?? null,
        })
      }
      if (url.pathname === '/api/big') return json(res, 200, { blob: 'z'.repeat(8 * 1024) })
      if (url.pathname === '/api/slow') return // never answers: the round times out
      if (url.pathname.startsWith('/upload')) {
        uploads.push({
          path: url.pathname,
          contentType: String(req.headers['content-type'] ?? ''),
          sha256: createHash('sha256').update(raw).digest('hex'),
          bytes: raw.length,
          raw,
        })
        return json(res, 201, { stored: raw.length })
      }
      return json(res, 404, { error: 'not_found' })
    })().catch(err => {
      if (!res.headersSent) res.statusCode = 500
      res.end(String(err))
    })
  })
  server.on('connection', s => {
    sockets.add(s)
    s.once('close', () => sockets.delete(s))
  })
  let closing: Promise<void> | undefined
  const close = (): Promise<void> =>
    (closing ??= (async () => {
      for (const s of sockets) s.destroy()
      server.closeAllConnections()
      server.close()
      await once(server, 'close')
    })())
  server.listen(0, '127.0.0.1')
  t.after(close)
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    uploads,
    deletes,
    close,
  }
}

/** Single-hop loopback transport standing in for the broker (bodies travel as UTF-8 text, as on the real port). */
function loopbackSend(
  persona: string,
  req: RuntimeHttpRequest,
  signal: AbortSignal,
): Promise<RuntimeHttpResponse> {
  const headers = stageOutboundHeaders({ ...req.headers, 'x-persona': persona })
  const body = sealedBodyOf(req, headers)
  return fetch(req.url, {
    method: req.method,
    headers,
    ...(body !== undefined ? { body: new Uint8Array(body) } : {}),
    redirect: 'manual',
    signal,
  }).then(async res => ({
    status: res.status,
    headers: Object.fromEntries(res.headers.entries()),
    body: await res.text(),
  }))
}

function hostFor(origin: string, extra: Partial<CodingProveHostOptions> = {}) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-kovo-run',
    targetOrigin: origin,
    send: loopbackSend,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    ...extra,
  })
}

const sha256 = (b: Buffer): string => createHash('sha256').update(b).digest('hex')

test('explore: a 1-line expression returns its value; explore never settles or emits findings', async t => {
  const lb = await startHttpLoopback(t)
  const counters: string[] = []
  const rejected: unknown[] = []
  try {
    const host = hostFor(lb.origin, {
      onCounter: n => counters.push(n),
      onRejected: r => rejected.push(r),
    })
    const one = await host.runExploreScript({
      script: `await kovo.user('anonymous').fetch('/api/health')`,
    })
    assert.equal(one.ok, true)
    assert.equal(one.exitCode, 0)
    // A returned Response serializes its data fields (like a DevTools `await fetch(url)`); read bodies via text():
    // `body` is the one-shot stream, which carries no own data (no body bytes in the return value).
    const value = one.returnValue as {
      status: number
      ok: boolean
      exchangeId: string
      body: unknown
    }
    assert.equal(value.status, 200)
    assert.equal(value.ok, true)
    assert.deepEqual(value.body, {})
    assert.equal(one.exchanges.length, 1)
    assert.equal(one.exchanges[0]!.exchangeId, value.exchangeId)
    assert.equal(one.exchanges[0]!.method, 'GET')
    assert.equal(one.exchanges[0]!.path, '/api/health')
    assert.equal(one.exchanges[0]!.persona, 'anonymous')

    const trailingSemicolon = await host.runExploreScript({
      script: `(await (await kovo.user('anonymous').fetch('/api/health')).json()).service;`,
    })
    assert.equal(trailingSemicolon.returnValue, 'loopback')

    const statements = await host.runExploreScript({
      script: `
        const r = await kovo.user('alice').fetch('/api/session')
        console.log('status', r.status)
        return { status: r.status, keys: Object.keys((await r.json())).sort() }
      `,
    })
    assert.equal(statements.ok, true)
    assert.deepEqual(statements.returnValue, {
      status: 200,
      keys: ['apiKey', 'csrf', 'download', 'echoedAuth', 'token'],
    })
    assert.deepEqual(statements.consoleLines, ['status 200'])
    // Explore mode is never a verdict: no settlement counters, no rejection taps, no confirmed field.
    assert.equal(rejected.length, 0)
    assert.ok(!counters.includes('coding_prove.calls'))
    assert.ok(!counters.some(c => c.startsWith('coding_prove.rejected')))
    assert.ok(!('confirmed' in statements))
  } finally {
    await lb.close()
  }
})

test('console.* is buffered, keeps target tokens readable, and is bounded by the byte budget', async t => {
  const lb = await startHttpLoopback(t)
  const counters: string[] = []
  try {
    const host = hostFor(lb.origin, { onCounter: n => counters.push(n) })
    const out = await host.runExploreScript({
      script: `
        const s = (await (await kovo.user('alice').fetch('/api/session')).json())
        console.log('csrf', s.csrf)
        console.info({ token: s.token })
        console.warn('key', s.apiKey)
        console.error(s.download, 42, null, undefined)
      `,
    })
    assert.equal(out.ok, true)
    assert.deepEqual(out.consoleLines, [
      `csrf ${TARGET_CSRF}`,
      `[info] {"token":"${TARGET_JWT}"}`,
      `[warn] key ${TARGET_API_KEY}`,
      `[error] ${TARGET_SIGNED_URL} 42 null undefined`,
    ])
    // The sandbox `console` is the frozen 4-method buffer, never the host console (no host stdout / stderr).
    const shape = await host.runExploreScript({
      script: `[Object.keys(console).sort(), Object.isFrozen(console), typeof console.trace]`,
    })
    assert.deepEqual(shape.returnValue, [['error', 'info', 'log', 'warn'], true, 'undefined'])
    // Preview keeps target tokens readable too.
    assert.ok(out.exchanges[0]!.preview.includes(TARGET_JWT))

    const flood = await host.runExploreScript({
      script: `for (let i = 0; i < 400; i += 1) console.log('line', i, 'x'.repeat(100))
               console.log('y'.repeat(${PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes * 2}))`,
    })
    const totalBytes = flood.consoleLines.reduce((n, l) => n + Buffer.byteLength(l) + 1, 0)
    assert.ok(totalBytes <= PROVE_SCRIPT_IO_BUDGETS.consoleBytes + 128)
    assert.match(flood.consoleLines.at(-1)!, /console line\(s\) dropped/)
    assert.ok(counters.includes('coding_prove.console_line_dropped'))

    const big = await host.runExploreScript({
      script: `await kovo.user('anonymous').fetch('/api/big')`,
    })
    assert.ok(
      Buffer.byteLength(big.exchanges[0]!.preview) <= PROVE_SCRIPT_IO_BUDGETS.previewBytes + 32,
    )
    assert.match(big.exchanges[0]!.preview, /\[\+\d+ bytes\]$/)
    assert.ok(big.exchanges[0]!.bytes > PROVE_SCRIPT_IO_BUDGETS.previewBytes)
  } finally {
    await lb.close()
  }
})

test('rejected proofs carry round-1 console + notes through the hosted runtime; target tokens stay readable', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startHttpLoopback(t)
  const rt = await createSeamScanRuntime({
    target: lb.origin,
    personas: {
      alice: { headers: { Authorization: `Bearer ${BEARER}` }, tenant: 't1', role: 'user' },
    },
  })
  try {
    const outcome = await rt.kernel.runProofScript!({
      oracle: 'tenancy_canary',
      script: `
        const s = (await (await kovo.user('alice').fetch('/api/session')).json())
        console.log('jwt', s.token, 'csrf', s.csrf)
      `,
    })
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.round, 1)
    const hint = outcome.hint ?? ''
    assert.deepEqual(outcome.console, {
      round1: [`jwt ${TARGET_JWT} csrf ${TARGET_CSRF}`],
      round2: [],
    })
    assert.ok(!hint.includes('jwt '), 'the console is structural, never duplicated into the hint')
  } finally {
    await rt.dispose()
    await lb.close()
  }
})

test('console applies no pattern redaction: only exact-value broker custody of persona credentials', async t => {
  const lb = await startHttpLoopback(t)
  // Seam broker custody (`live-egress`): persona auth injected on the wire, exact-value scrub on the way back.
  const secrets = [{ value: `Bearer ${BEARER}`, placeholder: '[redacted]' }]
  const custodySend: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const authed: Record<string, string> =
      persona === 'alice' ? { authorization: `Bearer ${BEARER}` } : {}
    const res = await loopbackSend(
      persona,
      { ...req, headers: { ...req.headers, ...authed } },
      signal,
    )
    return { ...res, body: stripNamedSecrets(res.body, secrets) }
  }
  const host = hostFor(lb.origin, { send: custodySend })
  try {
    const outcome = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const s = (await (await kovo.user('alice').fetch('/api/session')).json())
        console.log('echo', s.echoedAuth)
        console.log('jwt', s.token, 'csrf', s.csrf)
      `,
    })
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.round, 1)
    const lines = outcome.console?.round1 ?? []
    assert.deepEqual(
      lines,
      ['echo [redacted]', `jwt ${TARGET_JWT} csrf ${TARGET_CSRF}`],
      'target tokens stay readable',
    )
    assert.ok(
      !JSON.stringify(outcome).includes(BEARER),
      'the injected persona credential never surfaces',
    )
  } finally {
    await lb.close()
  }
})

test('errors carry the script line (wrapper offset adjusted) plus output recorded before the failure', async t => {
  const lb = await startHttpLoopback(t)
  try {
    const host = hostFor(lb.origin)
    // A TDZ read (declared below): an undeclared global would be refused by the static preflight instead.
    const runtime = await host.runExploreScript({
      script: [
        `console.log('before')`,
        `await kovo.user('anonymous').fetch('/api/health')`,
        `missingBinding.call()`,
        `console.log('after')`,
        `let missingBinding = null`,
      ].join('\n'),
    })
    assert.equal(runtime.ok, false)
    assert.equal(runtime.exitCode, 1)
    assert.equal(runtime.error?.name, 'ReferenceError')
    assert.equal(runtime.error?.line, 3)
    assert.equal(runtime.error?.errorClass, 'script_error')
    assert.deepEqual(runtime.consoleLines, ['before'])
    assert.equal(runtime.exchanges.length, 1)

    const thrown = await host.runExploreScript({
      script: `const x = 1\n\nthrow new TypeError('bad shape ' + x)`,
    })
    assert.equal(thrown.error?.name, 'TypeError')
    assert.equal(thrown.error?.message, 'bad shape 1')
    assert.equal(thrown.error?.line, 3)

    const syntax = await host.runExploreScript({ script: `const a = 1\nconst b = (\nlet c = 2` })
    assert.equal(syntax.error?.name, 'SyntaxError')
    assert.equal(syntax.error?.line, 3)

    // Proof rounds name the failing line in the verdict hint.
    const prove = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `console.log('r1')\nnope()\nlet nope`,
    })
    assert.equal(prove.reasonCode, 'script_error')
    assert.match(prove.hint ?? '', /at script line 2/)
    assert.deepEqual(prove.console?.round1, ['r1'])
  } finally {
    await lb.close()
  }
})

test('timeout returns partial output and always runs afterEach cleanups', async t => {
  const lb = await startHttpLoopback(t)
  try {
    const runtime = virtualHostRuntime()
    const inFlight = Promise.withResolvers<void>()
    const host = hostFor(lb.origin, {
      runtime,
      send: (persona, req, signal) => {
        if (new URL(req.url).pathname === '/api/slow') inFlight.resolve()
        return loopbackSend(persona, req, signal)
      },
    })
    const round = host.runExploreScript({
      timeoutMs: 300,
      script: `
        afterEach(() => kovo.user('alice').fetch('/api/items/cleanup-1', { method: 'DELETE' }))
        console.log('started')
        await kovo.user('anonymous').fetch('/api/health')
        await kovo.user('anonymous').fetch('/api/slow')
        console.log('unreachable')
      `,
    })
    await inFlight.promise
    await runtime.advance(300 + ORIGIN_QUIESCE_HOLD_MAX_MS)
    const out = await round
    assert.equal(out.ok, false)
    assert.equal(out.error?.errorClass, 'sandbox_timeout')
    assert.equal(out.error?.reasonCode, 'sandbox_timeout')
    assert.deepEqual(out.consoleLines, ['started'])
    assert.equal(out.exchanges[0]?.path, '/api/health')
    assert.deepEqual(lb.deletes, ['/api/items/cleanup-1'])
  } finally {
    await lb.close()
  }
})

test('broker refusals are catchable script errors and surface a structured reasonCode when uncaught', async t => {
  const lb = await startHttpLoopback(t)
  try {
    const host = hostFor(lb.origin)
    const caught = await host.runExploreScript({
      script: `
        const codes = []
        try { await kovo.user('anonymous').fetch('http://203.0.113.9/api') } catch (e) { codes.push(e.reasonCode) }
        const stranger = ['mal', 'lory'].join('')
        try { await kovo.user(stranger).fetch('/api/health') } catch (e) { codes.push(e.reasonCode) }
        try { await kovo.ws({ url: '/ws' }) } catch (e) { codes.push(e.code) }
        return codes
      `,
    })
    assert.equal(caught.ok, true)
    assert.deepEqual(caught.returnValue, ['off_scope_origin', 'sandbox_api_misuse', 'unavailable'])
    assert.equal(caught.exchanges.length, 0, 'refusals never reach the wire')

    const uncaught = await host.runExploreScript({
      script: `await kovo.user('anonymous').fetch('http://203.0.113.9/api')`,
    })
    assert.equal(uncaught.error?.errorClass, 'http_error')
    assert.equal(uncaught.error?.reasonCode, 'off_scope_origin')

    const persona = await host.runExploreScript({
      script: `const id = ['mal', 'lory'].join(''); await kovo.user(id).fetch('/x')`,
    })
    assert.equal(persona.error?.reasonCode, 'sandbox_api_misuse')
    assert.match(persona.error?.message ?? '', /mallory/)
  } finally {
    await lb.close()
  }
})

test('multipart and bodyBase64 bodies (non-UTF-8 too) arrive byte-exact; oversized and file-path parts fail closed', async t => {
  const lb = await startHttpLoopback(t)
  try {
    const host = hostFor(lb.origin)
    // NUL, control bytes, multi-byte code points, then bytes that are not valid UTF-8.
    const payload = Buffer.from([
      0x00, 0x01, 0x7f, 0x0a, 0x0d, 0xe2, 0x82, 0xac, 0xf0, 0x9f, 0x98, 0x80, 0x41, 0x89, 0xff,
    ])
    const out = await host.runExploreScript({
      args: { b64: payload.toString('base64') },
      script: `
        const a = await kovo.user('alice').fetch('/upload/form', { method: 'POST', multipart: [
          { name: 'title', value: 'quarterly "report"' },
          { name: 'file', filename: 'notes.bin', base64: kovo.args.b64 },
          { name: 'doc', filename: 'a.svg', contentType: 'image/svg+xml', value: '<svg/>' },
        ] })
        const b = await kovo.user('alice').fetch('/upload/raw', { method: 'PUT', bodyBase64: kovo.args.b64 })
        return [a.status, b.status]
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, [201, 201])
    const [form, raw] = lb.uploads
    assert.ok(form && raw)
    const boundary = /^multipart\/form-data; boundary=(\S+)$/.exec(form.contentType)?.[1]
    assert.ok(boundary, form.contentType)
    const expected = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="title"\r\n` +
          'Content-Type: text/plain; charset=utf-8\r\n\r\nquarterly "report"\r\n' +
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="notes.bin"\r\n` +
          'Content-Type: application/octet-stream\r\n\r\n',
      ),
      payload,
      Buffer.from(
        `\r\n--${boundary}\r\nContent-Disposition: form-data; name="doc"; filename="a.svg"\r\n` +
          `Content-Type: image/svg+xml\r\n\r\n<svg/>\r\n--${boundary}--\r\n`,
      ),
    ])
    assert.equal(form.sha256, sha256(expected), 'multipart bytes are exact on the wire')
    assert.equal(raw.contentType, 'application/octet-stream')
    assert.equal(raw.sha256, sha256(payload), 'bodyBase64 bytes are exact on the wire')
    // Transcript metadata covers the recorded transcript (binary bytes as a content digest), never the raw body.
    const transcript = proveWireBodyTranscript({ bodyBase64: payload.toString('base64') })
    assert.ok(transcript.includes(sha256(payload)))
    assert.deepEqual(out.exchanges[1]!.requestBody, bodyDigestOf(transcript))

    const refused = await host.runExploreScript({
      args: {
        huge: Buffer.alloc(PROVE_SCRIPT_IO_BUDGETS.requestBodyBytes + 1, 0x61).toString('base64'),
      },
      script: `
        const codes = []
        const tryIt = async req => {
          try { await kovo.user('alice').fetch('/upload/x', { method: 'POST', ...req }) } catch (e) { codes.push(e.reasonCode) }
        }
        await tryIt({ bodyBase64: kovo.args.huge })
        await tryIt({ multipart: [{ name: 'f', path: '/etc/hosts' }] })
        await tryIt({ bodyBase64: 'not base64!' })
        await tryIt({ multipart: [{ name: 'a\\r\\nX-Injected: 1', value: 'v' }] })
        await tryIt({ bodyBase64: 'QQ==', json: { a: 1 } })
        return codes
      `,
    })
    assert.equal(refused.ok, true, JSON.stringify(refused.error))
    assert.deepEqual(refused.returnValue, [
      'request_body_too_large',
      'invalid_multipart',
      'invalid_base64',
      'invalid_multipart',
      'sandbox_api_misuse',
    ])
    assert.equal(lb.uploads.length, 2, 'refused bodies never reach the wire')
  } finally {
    await lb.close()
  }
})

// ---------------------------------------------------------------------------------------------
// Production seam WebSocket port
// ---------------------------------------------------------------------------------------------

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

function serverFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  const header =
    payload.length < 126
      ? Buffer.from([0x81, payload.length])
      : Buffer.from([0x81, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([header, payload])
}

function takeClientFrames(state: { buf: Buffer }): Array<{ opcode: number; text: string }> {
  const out: Array<{ opcode: number; text: string }> = []
  for (;;) {
    const { buf } = state
    if (buf.length < 2) return out
    let len = buf[1]! & 0x7f
    let off = 2
    if (len === 126) {
      if (buf.length < 4) return out
      len = buf.readUInt16BE(2)
      off = 4
    }
    if (buf.length < off + 4 + len) return out
    const mask = buf.subarray(off, off + 4)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = buf[off + 4 + i]! ^ mask[i % 4]!
    out.push({ opcode: buf[0]! & 0x0f, text: data.toString('utf8') })
    state.buf = buf.subarray(off + 4 + len)
  }
}

/** Loopback `graphql-transport-ws` server echoing the upgrade's auth header + subscribe variables, then closing. */
async function startWsLoopback(t: TestContext): Promise<{
  origin: string
  dials: number[]
  close(): Promise<void>
}> {
  const sockets = new Set<Socket>()
  const dials: number[] = []
  const server = createServer((_req, res) => void res.writeHead(426).end())
  server.on('upgrade', (req, socket: Socket) => {
    dials.push(Date.now())
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        'Sec-WebSocket-Protocol: graphql-transport-ws',
        '',
        '',
      ].join('\r\n'),
    )
    const state = { buf: Buffer.alloc(0) }
    const send = (frame: unknown): void => {
      if (!socket.destroyed) socket.write(serverFrame(JSON.stringify(frame)))
    }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const frame of takeClientFrames(state)) {
        if (frame.opcode === 0x8) {
          socket.end()
          continue
        }
        const msg = JSON.parse(frame.text) as Record<string, unknown>
        if (msg.type === 'connection_init') send({ type: 'connection_ack' })
        if (msg.type === 'subscribe') {
          const payload = msg.payload as { variables?: unknown }
          const echo = { vars: payload.variables ?? null, auth: req.headers.authorization ?? null }
          send({ id: msg.id, type: 'next', payload: { data: { onEvent: echo } } })
          send({ id: msg.id, type: 'complete' })
          if (!socket.destroyed) socket.write(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
        }
      }
    })
    socket.on('error', () => socket.destroy())
  })
  let closing: Promise<void> | undefined
  const close = (): Promise<void> =>
    (closing ??= (async () => {
      for (const s of sockets) s.destroy()
      server.closeAllConnections()
      server.close()
      await once(server, 'close')
    })())
  server.listen(0, '127.0.0.1')
  t.after(close)
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    dials,
    close,
  }
}

function seamGrant(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>([
    [
      'alice',
      {
        id: 'p-alice',
        handle: 'alice',
        roleLabel: 'Alice',
        authKind: 'bearer',
        headerName: 'Authorization',
        originAllowlist: [origin],
        secret: BEARER,
        canaryMarkers: [],
      },
    ],
  ])
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    personas,
    canRead: o => o === origin,
    audit: () => {},
  }
}

test('seam kovo.ws: brokered conversation with persona auth, fact-log record, and persona refusal', async t => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startWsLoopback(t)
  const factLog = new HostFactLog()
  const events: string[] = []
  const run = new AbortController()
  const egress = {
    host: {
      runtime: liveHostRuntime,
      broker: new SealedRunBroker({ rejectUnauthorized: false }),
      signal: run.signal,
      storage: {
        checkBudgetExceeded: () => false,
        event: (_runId: string, kind: string) => void events.push(kind),
      },
    },
    run: { id: 'run-seam-ws', scopeRevision: 1 },
    assignmentId: 'asg-1',
    grant: seamGrant(lb.origin),
    secrets: [{ value: BEARER, placeholder: '[redacted]' }],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const sendWebsocket = createV9BrokerWebSocketTransport(egress)
  assert.ok(sendWebsocket, 'RequestBroker exposes the WebSocket path')
  try {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'run-seam-ws',
      targetOrigin: lb.origin,
      send: loopbackSend,
      personas: attestedPersonas([
        { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
      ]),
      sendWebsocket: {
        kind: 'bound',
        send: (persona, req, quiesce, exchangeId, round, _forkDial, caller) => {
          assert.equal(quiesce.kind, 'hop_lease', 'an explore kovo.ws hop holds no round lease')
          return sendWebsocket(persona, req, { kind: 'hop_lease' }, exchangeId, round, null, caller)
        },
      },
    })
    const out = await host.runExploreScript({
      args: { bearer: BEARER },
      script: `
        const r = await kovo.ws({
          url: '/graphql', persona: 'alice', protocol: 'graphql-transport-ws',
          initMessage: { type: 'connection_init' },
          subscribeMessage: {
            id: '1', type: 'subscribe',
            payload: { query: 'subscription S { onEvent { n } }', variables: { n: 7 } },
          },
        })
        let refused = null
        try { await kovo.ws({ url: '/graphql', persona: 'mallory', protocol: 'graphql-transport-ws', subscribeMessage: 'subscription { a }' }) }
        catch (e) { refused = e.reasonCode }
        const text = JSON.stringify(r.frames)
        const last = r.frames.filter(f => f.direction === 'received').map(f => JSON.parse(f.data).type).at(-1)
        console.log('outcome', last)
        return { connected: r.connected, outcome: last,
                 echoedVars: r.frames.some(f => f.data.includes('"n":7')),
                 bearerLeaked: text.includes(kovo.args.bearer), refused }
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, {
      connected: true,
      outcome: 'complete',
      echoedVars: true,
      bearerLeaked: false,
      refused: 'ws_unknown_persona',
    })
    assert.deepEqual(out.consoleLines, ['outcome complete'])
    assert.equal(lb.dials.length, 1, 'the unconfigured persona never dialed')
    const wsFacts = factLog.orderedExchanges().filter(f => f.sessionRole === 'websocket')
    assert.equal(wsFacts.length, 1)
    const fact = wsFacts[0]!
    assert.equal(fact.method, 'WS', 'a WS conversation is a mutating hop, never a replay-safe GET')
    assert.match(
      fact.exchangeId,
      /^run-seam-ws:.+:ws1$/,
      "one fact under the prove host's host-minted id",
    )
    assert.equal(fact.status, 101)
    assert.equal(
      fact.requestHeaders?.['origin'],
      lb.origin,
      'the upgrade request headers are recorded',
    )
    assert.ok(
      !events.includes('coding_prove.quiesce.dispatch_recorded_unadmitted'),
      'the barrier admitted it',
    )
    assert.equal(fact.actor, 'alice')
    assert.equal(fact.pathAndQuery, '/graphql')
    assert.ok(
      !JSON.stringify(fact).includes(BEARER),
      'fact log never stores the persona credential',
    )
    assert.match(fact.rawRequestBody ?? '', /subscribe/)
    assert.match(fact.rawResponseBody ?? '', /onEvent/)
    assert.equal((egress.metrics as { probesSent: number }).probesSent, 1)

    // Run abort tears the port down before any further dial.
    run.abort(new Error('run aborted'))
    await assert.rejects(
      sendWebsocket!(
        null,
        { origin: lb.origin, pathAndQuery: '/graphql' },
        { kind: 'hop_lease' },
        'run-seam-ws:aborted:ws1',
        'explore:2',
        null,
        RUN_SESSION_CALLER,
      ),
    )
    assert.equal(lb.dials.length, 1)
  } finally {
    await lb.close()
  }
})
