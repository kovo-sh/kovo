/**
 * Binary bodies, round-isolated session jars and the polyglot response view, end to end through the production live
 * seam (`buildCodingSwarmRuntimeFromSeam` over a real `RequestBroker` via `createV9BrokerTransport`) against one real
 * loopback HTTP target.
 *
 * Proves:
 *   1. an in-memory PNG (`0x89 0x50 0x4E 0x47 ...`, non-UTF-8) sent as a `multipart` part, as `bodyBase64`, and as a
 *      `Uint8Array` body in a proof round arrives byte-identical on the wire (never UTF-8 re-encoded, never refused). An
 *      explore round refuses all three before they leave: it shares the app's data with the rest of the run;
 *   2. a GET `Set-Cookie` inside an explore round / proof Round 1 rides that round's later POST, and never leaks into
 *      another explore round, into Round 2, into another persona, or into the persona's run jar;
 *   3. `res.ok`, `res.headers.get()` / `getSetCookie()`, `DOMParser` over `await res.text()` and a line-framed Flight read work live.
 *
 * Defensive QA verification only: every exchange is a benign loopback request against a host-owned fixture.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'

import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import type { EngineHttpRequest } from '../src/server/engine/engine-contracts.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import type { GridPrincipal } from '../src/server/engine/proxy-grid.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PNG = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0xff, 0xfe, 0x80, 0xc3,
])
const TOKENS: Readonly<Record<string, string>> = {
  'Bearer tok-victim-5c1e9a': 'victim',
  'Bearer tok-peer-8d2f4b': 'peer',
}
const FLIGHT = '0:{"a":"$@1","f":"","b":"dev"}\n1:{"owner":"u-2","items":[1,2]}\n'

interface Hit {
  readonly method: string
  readonly path: string
  readonly persona: string
  readonly cookie: string
  readonly contentType: string
  readonly body: Buffer
}

const hits: Hit[] = []
const records = new Map<string, { id: string; note: unknown }>()
let sidSeq = 0
let origin = ''

function reply(res: ServerResponse, status: number, body: string, headers = {}): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(body)
}

function handle(req: IncomingMessage, res: ServerResponse, body: Buffer): void {
  const url = new URL(req.url ?? '/', 'http://fixture.local')
  const persona = TOKENS[String(req.headers.authorization ?? '')] ?? 'anonymous'
  const cookie = String(req.headers.cookie ?? '')
  const contentType = String(req.headers['content-type'] ?? '')
  hits.push({ method: req.method ?? 'GET', path: url.pathname, persona, cookie, contentType, body })
  if (url.pathname === '/login') {
    res.writeHead(200, {
      'content-type': 'text/html',
      'set-cookie': `round_sid=s${++sidSeq}; Path=/`,
      'x-fixture-trace': 'trace-7',
    })
    res.end(
      '<form><input type="hidden" name="csrf" value="tok&amp;42"></form>' +
        '<meta name="app-version" content="7.1">',
    )
    return
  }
  if (url.pathname === '/flight') {
    return reply(res, 200, FLIGHT, { 'content-type': 'text/x-component' })
  }
  if (url.pathname.startsWith('/upload/')) {
    return reply(res, 201, JSON.stringify({ stored: body.length }))
  }
  if (url.pathname === '/whoami') return reply(res, 200, JSON.stringify({ cookie }))
  if (req.method === 'POST' && url.pathname === '/api/records') {
    if (persona === 'anonymous') return reply(res, 401, '{}')
    const id = String(100 + records.size + 1)
    const rec = { id, note: (JSON.parse(body.toString('utf8') || '{}') as { note?: unknown }).note }
    records.set(id, rec)
    return reply(res, 201, JSON.stringify(rec))
  }
  const rec = records.get(url.pathname.split('/').pop() ?? '')
  // The fixture's planted gap: a signed-out read serves the record another tenant's member is refused.
  if (rec && persona === 'peer') return reply(res, 403, '{}')
  if (req.method === 'GET' && rec) {
    return reply(res, 200, JSON.stringify(rec))
  }
  reply(res, 404, '{}')
}

const server = createServer((req, res) => {
  const chunks: Buffer[] = []
  req.on('data', c => chunks.push(c as Buffer))
  req.on('end', () => handle(req, res, Buffer.concat(chunks)))
})
const dirs: string[] = []

before(async () => {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
  await new Promise<void>(resolve => server.close(() => resolve()))
})

const roundSid = (cookie: string): string | null => /round_sid=(s\d+)/.exec(cookie)?.[1] ?? null

interface RuntimeUnderTest {
  readonly runtime: KovoScanRuntime
  /** Wire requests the seam handed the broker. */
  readonly sent: EngineHttpRequest[] | null
  /** What the run recorded of its requests. */
  readonly factLog: HostFactLog
  close(): Promise<void>
}

/** The live seam over the real egress of a run (the production `createV9BrokerTransport`). */
function seamRuntime(t: TestContext): RuntimeUnderTest {
  const account = { roleLabel: 'admin', privilege: 'admin', authKind: 'bearer' } as const
  const run = realGrant(t, {
    origins: [origin],
    maxRpsPerOrigin: 200,
    personas: [
      { ...account, handle: 'victim', tenantRef: 'tenant-a', secret: 'tok-victim-5c1e9a' },
      { ...account, handle: 'peer', tenantRef: 'tenant-b', secret: 'tok-peer-8d2f4b' },
    ],
  })
  // ONE run fact log: the egress records every brokered hop into it, the prove host reads its run-wide window.
  const egress = realEgressContext(run)
  const transport = createV9BrokerTransport(egress)
  const sent: EngineHttpRequest[] = []
  const dir = mkdtempSync(join(tmpdir(), 'binary-session-wire-'))
  dirs.push(dir)
  const principal = (id: string, tenantId: string): GridPrincipal => ({
    ...{ id, tenantId, role: 'admin', privilegeTier: 'high', authState: 'active' },
    multiTenant: false,
  })
  const seam = createTestExecutionSeam({
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    storage: run.stored.store,
    v9Transport: req => {
      sent.push(req)
      return transport(req)
    },
    allowedOrigins: [origin],
    principals: [principal('victim', 'tenant-a'), principal('peer', 'tenant-b')],
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      // The run log the egress records into: sibling-free, so `priorRunGrants` stay empty and the window is quiesced.
      factLog: egress.factLog,
      personas: run.personas,
      // The run FindingSink's direct host-receipt port (the 2-round kernel verdict itself is the prove host's).
      persistHostConfirmedReceipt: () => ({ findingId: 'finding-binary-session', created: true }),
      hostBreaker: run.graph.originBudgetBreaker,
      closeWorkerShellPool: async () => {},
    },
    transcript: { directory: dir, sessionId: 'session-binary' },
    getMetrics: () => ({ ...egress.metrics, elapsedMs: 1 }),
  })
  const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: run.run.id })
  return {
    ...{ runtime: bridge.runtime, sent, factLog: egress.factLog },
    close: async () => void (await bridge.close()),
  }
}

/**
 * Uploads three ways in one proof round. A prove answers with what its script printed only when it does not confirm: the last
 * read is one the app refuses, so round 1 is the only round and its lines come back.
 */
const UPLOAD_ROUND = `
  const login = await kovo.user('victim').fetch('/login')
  const form = await kovo.user('victim').fetch('/upload/form', { method: 'POST', multipart: [
    { name: 'title', value: 'avatar' },
    { name: 'file', filename: 'a.png', contentType: 'image/png', base64: kovo.args.png },
  ] })
  const raw = await kovo.user('victim').fetch('/upload/raw', {
    method: 'POST',
    bodyBase64: kovo.args.png, headers: { 'Content-Type': 'image/png' },
  })
  const bytes = await kovo.user('victim').fetch('/upload/bytes', { method: 'POST', body: new Uint8Array(kovo.args.pngBytes) })
  const flight = await kovo.user('victim').fetch('/flight')
  const doc = new DOMParser().parseFromString(await login.text(), 'text/html')
  const sidCookie = login.headers.getSetCookie().find(c => c.startsWith('round_sid='))
  // A React Flight body is line-framed <id>:<json>: read it with text(), never json().
  const flightRows = (await flight.text()).split('\\n').filter(Boolean).map(l => JSON.parse(l.slice(l.indexOf(':') + 1)))
  console.log(JSON.stringify({
    ok: login.ok,
    setCookie: login.headers.get('SET-COOKIE'),
    trace: login.headers.get('X-Fixture-Trace'),
    sid: sidCookie.slice('round_sid='.length).split(';')[0],
    csrf: doc.querySelector('input[name="csrf"]').getAttribute('value'),
    version: doc.querySelector('meta[name="app-version"]').getAttribute('content'),
    flight: flightRows[1],
    statuses: [form.status, raw.status, bytes.status],
    stored: [(await form.json()).stored, (await raw.json()).stored, (await bytes.json()).stored],
  }))
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() => kovo.user('victim').fetch('/api/records', { method: 'POST', json: { note: canary } }))
  await kovo.probe(async () => kovo.user('peer').fetch('/api/records/' + (await created.json()).id))
`

const PROOF_SCRIPT = `
  await kovo.user('victim').fetch('/login')
  const canary = kovo.mint('victimCanary')
  const created = await kovo.setup(() => kovo.user('victim').fetch('/api/records', { method: 'POST', json: { note: canary } }))
  const rec = (await created.json())
  await kovo.users.anon.fetch('/api/records', { method: 'POST', json: { note: 'draft' } })
  await kovo.user('peer').fetch('/api/records/' + rec.id)
  await kovo.probe(() => kovo.users.anon.fetch('/api/records/' + rec.id))
`

/** The PNG part's exact wire bytes inside a multipart body (between its part head and the next boundary). */
function pngPartOf(body: Buffer): Buffer {
  const head = Buffer.from('Content-Type: image/png\r\n\r\n')
  const at = body.indexOf(head)
  assert.ok(at >= 0, 'PNG part head present')
  const start = at + head.length
  const end = body.indexOf(Buffer.from('\r\n--'), start)
  return body.subarray(start, end)
}

for (const [name, make] of [['live seam (RequestBroker)', seamRuntime]] as const) {
  describe(`binary bodies + round-isolated session jars: ${name}`, () => {
    test('in-memory PNG bytes arrive byte-identical; the response view helpers work live', async t => {
      const rut = make(t)
      try {
        const from = hits.length
        const out = await rut.runtime.kernel.runProofScript!({
          ...{ oracle: 'tenancy_canary', mode: 'read', targetPath: '/api/records/101' },
          script: UPLOAD_ROUND,
          args: { png: PNG.toString('base64'), pngBytes: [...PNG] },
        })
        assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data', JSON.stringify(out))
        const value = JSON.parse(out.console?.round1[0] ?? '') as Record<string, unknown>
        const sid = roundSid(String(value['setCookie']))
        assert.ok(sid, 'Set-Cookie readable through a case-insensitive header()')
        const { setCookie: _setCookie, stored, ...view } = value
        assert.deepEqual(view, {
          ok: true,
          trace: 'trace-7',
          sid,
          csrf: 'tok&42',
          version: '7.1',
          flight: { owner: 'u-2', items: [1, 2] },
          statuses: [201, 201, 201],
        })
        assert.deepEqual((stored as number[]).slice(1), [PNG.length, PNG.length])

        const round = hits.slice(from)
        const form = round.find(h => h.path === '/upload/form')!
        assert.match(form.contentType, /^multipart\/form-data; boundary=/)
        assert.equal(
          Buffer.compare(pngPartOf(form.body), PNG),
          0,
          'multipart PNG part is byte-identical',
        )
        assert.ok(
          form.body.includes(Buffer.from('name="title"')),
          'text part rides beside the bytes',
        )
        const raw = round.find(h => h.path === '/upload/raw')!
        assert.equal(Buffer.compare(raw.body, PNG), 0, 'bodyBase64 is byte-identical')
        assert.equal(raw.contentType, 'image/png', "the script's content type is kept")
        const bytes = round.find(h => h.path === '/upload/bytes')!
        assert.equal(Buffer.compare(bytes.body, PNG), 0, 'Uint8Array body is byte-identical')
        assert.equal(bytes.contentType, 'application/octet-stream')
        // The GET Set-Cookie rides this round's later POSTs.
        for (const h of [form, raw, bytes]) assert.equal(roundSid(h.cookie), sid, h.path)

        if (rut.sent) {
          const wire = rut.sent.filter(r => r.path.startsWith('/upload/'))
          assert.equal(wire.length, 3)
          assert.ok(wire[0]!.multipartParts && wire[0]!.body === undefined)
          assert.equal(wire[1]!.bodyBase64, PNG.toString('base64'))
          assert.equal(wire[2]!.bodyBase64, PNG.toString('base64'))
          assert.equal(
            new Set(rut.sent.slice(0, 5).map(r => r.session)).size,
            1,
            'one jar key per round',
          )
          assert.match(rut.sent[4]!.session ?? '', /^r1:\d+@[0-9a-f]{12}$/)
        }
        // The run records a digest, never the raw upload bytes.
        const recorded = rut.factLog.orderedExchanges().find(e => e.pathAndQuery === '/upload/raw')
        const sha256 = createHash('sha256').update(PNG).digest('hex')
        assert.equal(recorded?.rawRequestBody, `[binary sha256:${sha256} bytes:${PNG.length}]`)
      } finally {
        await rut.close()
      }
    })

    test('an explore round refuses each upload before it leaves, and lists a plain write by its size', async t => {
      const rut = make(t)
      try {
        const from = hits.length
        const uploads = {
          form: `multipart: [{ name: 'file', filename: 'a.png', contentType: 'image/png', base64: kovo.args.png }]`,
          raw: `bodyBase64: kovo.args.png, headers: { 'Content-Type': 'image/png' }`,
          bytes: `body: new Uint8Array(kovo.args.pngBytes)`,
        }
        for (const [kind, body] of Object.entries(uploads)) {
          const refused = await rut.runtime.kernel.runExploreScript!({
            script: `await kovo.user('victim').fetch('/upload/${kind}', { method: 'POST', ${body} })`,
            args: { png: PNG.toString('base64'), pngBytes: [...PNG] },
          })
          assert.equal(refused.error?.reasonCode, 'BROKER_DENIED', kind)
          assert.match(refused.error.message, /shared_recon_destructive_refused/)
        }
        assert.deepEqual(hits.slice(from), [])

        const note = JSON.stringify({ note: 'a plain write' })
        const out = await rut.runtime.kernel.runExploreScript!({
          script: `await kovo.user('victim').fetch('/api/records', { method: 'POST', json: { note: 'a plain write' } })`,
        })
        assert.equal(out.ok, true, JSON.stringify(out.error))
        assert.match(rut.sent?.at(-1)?.session ?? '', /^explore:\d+@[0-9a-f]{12}$/)
        const recorded = out.exchanges.find(e => e.path === '/api/records')
        assert.equal(recorded?.requestBody?.bytes, note.length)
        assert.equal(hits.at(-1)?.body.toString(), note)
      } finally {
        await rut.close()
      }
    })

    test('a round Set-Cookie never leaks into another explore round, Round 2, another persona or the run jar', async t => {
      const rut = make(t)
      try {
        const first = await rut.runtime.kernel.runExploreScript!({
          script: `await kovo.user('victim').fetch('/login'); return (await (await kovo.user('victim').fetch('/whoami')).json()).cookie`,
        })
        assert.equal(first.ok, true, JSON.stringify(first.error))
        const sid = roundSid(String(first.returnValue))
        assert.ok(sid, 'explore GET Set-Cookie rides the same round')
        const second = await rut.runtime.kernel.runExploreScript!({
          script: `return (await (await kovo.user('victim').fetch('/whoami')).json()).cookie`,
        })
        assert.equal(roundSid(String(second.returnValue)), null, 'explore rounds never share a jar')

        const from = hits.length
        const proof = await rut.runtime.kernel.runProofScript!({
          oracle: 'tenancy_canary',
          mode: 'read',
          targetPath: '/api/records/101',
          script: PROOF_SCRIPT,
        })
        assert.equal(proof.confirmed, true, JSON.stringify(proof))
        assert.equal(proof.round, 2)
        const proofHits = hits.slice(from)
        const logins = proofHits.filter(h => h.path === '/login')
        const posts = proofHits.filter(
          h => h.path === '/api/records' && h.method === 'POST' && h.persona === 'victim',
        )
        assert.equal(logins.length, 2)
        assert.equal(posts.length, 2)
        assert.equal(roundSid(logins[0]!.cookie), null)
        const r1Sid = roundSid(posts[0]!.cookie)
        assert.ok(r1Sid, 'Round 1 GET Set-Cookie rides the Round 1 POST')
        assert.equal(roundSid(logins[1]!.cookie), null, 'Round 1 cookie never reaches Round 2')
        const r2Sid = roundSid(posts[1]!.cookie)
        assert.ok(r2Sid && r2Sid !== r1Sid, 'Round 2 rides only its own Set-Cookie')
        for (const h of proofHits.filter(x => x.persona === 'peer')) {
          assert.equal(roundSid(h.cookie), null, 'a persona never rides another persona round jar')
        }
        if (rut.sent) {
          const keys = new Set(rut.sent.slice(-10).map(r => r.session))
          assert.ok([...keys].some(k => /^r1:\d+@[0-9a-f]{12}$/.test(k ?? '')))
          assert.ok([...keys].some(k => /^r2:\d+@[0-9a-f]{12}$/.test(k ?? '')))
        }

        const runJar = await rut.runtime.broker.send('victim', {
          round: { kind: 'no_round', reason: 'test' },
          method: 'GET',
          url: `${origin}/whoami`,
        })
        const seen = (JSON.parse(runJar.body) as { cookie: string }).cookie
        assert.equal(roundSid(seen), null, 'round jars never leak into the persona run jar')
      } finally {
        await rut.close()
      }
    })
  })
}
