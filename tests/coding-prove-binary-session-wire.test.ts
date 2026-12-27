/**
 * Binary bodies, round-isolated session jars and the polyglot response view, end to end through the production live
 * seam (`buildCodingSwarmRuntimeFromSeam` over a real `RequestBroker` via `createV9BrokerTransport`) against one real
 * loopback HTTP target.
 *
 * Proves:
 *   1. an in-memory PNG (`0x89 0x50 0x4E 0x47 ...`, non-UTF-8) sent as a `multipart` part, as `bodyBase64`, and as a
 *      `Uint8Array` body arrives byte-identical on the wire (never UTF-8 re-encoded, never refused);
 *   2. a GET `Set-Cookie` inside an explore round / proof Round 1 rides that round's later POST, and never leaks into
 *      another explore round, into Round 2, into another persona, or into the persona's run jar;
 *   3. `res.ok`, `res.headers.get()` / `getSetCookie()`, `DOMParser` over `await res.text()` and a line-framed Flight read work live.
 *
 * Defensive QA verification only: every exchange is a benign loopback request against a host-owned fixture.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import type { EngineHttpRequest } from '../src/server/engine/engine-contracts.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import {
  createV9BrokerTransport,
  type V9EgressCtx,
  type V9EngineHttpRequest,
} from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { NO_FRONTIER_STORE } from './helpers/seam-test-factory.ts'

const brokerStore = primedEventStore('coding-prove-binary-session-wire', after)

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
  close(): Promise<void>
}

function brokerPersona(handle: string, secret: string, tenant: string): ResolvedPersona {
  const persona = {
    id: `persona-${handle}`,
    handle,
    roleLabel: 'admin',
    privilege: 'admin',
    tenantRef: tenant,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret,
    canaryMarkers: [],
  }
  return persona as unknown as ResolvedPersona
}

/** The live seam over a real `RequestBroker` (the production `createV9BrokerTransport` egress). */
function seamRuntime(): RuntimeUnderTest {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([
      ['victim', brokerPersona('victim', 'tok-victim-5c1e9a', 'tenant-a')],
      ['peer', brokerPersona('peer', 'tok-peer-8d2f4b', 'tenant-b')],
    ]),
  }
  let n = 0
  // ONE run fact log: the egress records every brokered hop into it, the prove host reads its run-wide window.
  const factLog = new HostFactLog()
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({
        rejectUnauthorized: false,
        storage: brokerStore,
      }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: 'run-binary-session', scopeRevision: 1 },
    assignmentId: 'asg-binary-session',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 120_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const transport = createV9BrokerTransport(egress)
  const sent: EngineHttpRequest[] = []
  const dir = mkdtempSync(join(tmpdir(), 'binary-session-wire-'))
  dirs.push(dir)
  const principal = (id: string, tenantId: string) => ({
    id,
    tenantId,
    role: 'admin',
    privilegeTier: 'high',
    authState: 'active',
    multiTenant: false,
  })
  const seam = {
    hostRuntime: liveHostRuntime,
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    storage: {
      event: () => {},
      listEndpoints: () => [],
      run: (id: string) => ({
        id,
        approvedPersonaIds: ['victim', 'peer'],
        budgetUsd: 5,
        spentUsd: 0,
      }),
    },
    frontierStore: NO_FRONTIER_STORE,
    v9Transport: (req: V9EngineHttpRequest) => {
      sent.push(req)
      return transport(req)
    },
    allowedOrigins: [origin],
    principals: [principal('victim', 'tenant-a'), principal('peer', 'tenant-b')],
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      // The run log the egress records into: sibling-free, so `priorRunGrants` stay empty and the window is quiesced.
      factLog,
      personas: new Map([
        ['victim', {}],
        ['peer', {}],
      ]),
      // The run FindingSink's direct host-receipt port (the 2-round kernel verdict itself is the prove host's).
      persistHostConfirmedReceipt: () => ({ findingId: 'finding-binary-session', created: true }),
      hostBreaker: { check: () => ({ quarantined: false }) },
      closeWorkerShellPool: async () => {},
    },
    transcript: { directory: dir, sessionId: 'session-binary' },
    getMetrics: () => ({ probesSent: n, costUsd: 0, tokens: 0, elapsedMs: 1 }),
  } as unknown as V9Option7ExecutionSeam
  const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-binary-session' })
  return { runtime: bridge.runtime, sent, close: async () => void (await bridge.close()) }
}

const EXPLORE_UPLOAD = `
  const login = await kovo.http('victim', '/login')
  const form = await kovo.http('victim', '/upload/form', { method: 'POST', multipart: [
    { name: 'title', value: 'avatar' },
    { name: 'file', filename: 'a.png', contentType: 'image/png', base64: kovo.args.png },
  ] })
  const raw = await kovo.http('victim', '/upload/raw', {
    method: 'POST',
    bodyBase64: kovo.args.png, headers: { 'Content-Type': 'image/png' },
  })
  const bytes = await kovo.http('victim', '/upload/bytes', { method: 'POST', body: new Uint8Array(kovo.args.pngBytes) })
  const flight = await kovo.http('victim', '/flight')
  const doc = new DOMParser().parseFromString(await login.text(), 'text/html')
  const sidCookie = login.headers.getSetCookie().find(c => c.startsWith('round_sid='))
  // A React Flight body is line-framed <id>:<json>: read it with text(), never json().
  const flightRows = (await flight.text()).split('\\n').filter(Boolean).map(l => JSON.parse(l.slice(l.indexOf(':') + 1)))
  return {
    ok: login.ok,
    setCookie: login.headers.get('SET-COOKIE'),
    trace: login.headers.get('X-Fixture-Trace'),
    sid: sidCookie.slice('round_sid='.length).split(';')[0],
    csrf: doc.querySelector('input[name="csrf"]').getAttribute('value'),
    version: doc.querySelector('meta[name="app-version"]').getAttribute('content'),
    flight: flightRows[1],
    statuses: [form.status, raw.status, bytes.status],
    stored: [(await form.json()).stored, (await raw.json()).stored, (await bytes.json()).stored],
  }
`

const PROOF_SCRIPT = `
  await kovo.http('victim', '/login')
  const canary = kovo.mint('victimCanary')
  const created = await kovo.http('victim', {
    method: 'POST', url: '/api/records', json: { note: canary },
  })
  kovo.bind({ victimSetup: created })
  const rec = (await created.json())
  await kovo.http('anonymous', { method: 'POST', url: '/api/records', json: { note: 'draft' } })
  await kovo.http('peer', { method: 'GET', url: '/api/records/' + rec.id })
  await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '/api/records/' + rec.id }) })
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
    test('in-memory PNG bytes arrive byte-identical; the response view helpers work live', async () => {
      const rut = make()
      try {
        const from = hits.length
        const out = await rut.runtime.kernel.runExploreScript!({
          script: EXPLORE_UPLOAD,
          args: { png: PNG.toString('base64'), pngBytes: [...PNG] },
        })
        assert.equal(out.ok, true, JSON.stringify(out.error))
        const value = out.returnValue as Record<string, unknown>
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
        // The GET Set-Cookie rides this explore round's later POSTs.
        for (const h of [form, raw, bytes]) assert.equal(roundSid(h.cookie), sid, h.path)

        if (rut.sent) {
          const wire = rut.sent.filter(r => r.path.startsWith('/upload/'))
          assert.equal(wire.length, 3)
          assert.ok(wire[0]!.multipartParts && wire[0]!.body === undefined)
          assert.equal(wire[1]!.bodyBase64, PNG.toString('base64'))
          assert.equal(wire[2]!.bodyBase64, PNG.toString('base64'))
          assert.equal(
            new Set(rut.sent.slice(-5).map(r => r.session)).size,
            1,
            'one jar key per round',
          )
          assert.match(rut.sent.at(-1)!.session ?? '', /^explore:\d+@[0-9a-f]{12}$/)
        }
        // Recorded transcripts carry a digest, never the raw upload bytes.
        const recorded = out.exchanges.find(e => e.path === '/upload/raw')
        assert.ok(recorded?.requestBody && recorded.requestBody.bytes > 0)
      } finally {
        await rut.close()
      }
    })

    test('a round Set-Cookie never leaks into another explore round, Round 2, another persona or the run jar', async () => {
      const rut = make()
      try {
        const first = await rut.runtime.kernel.runExploreScript!({
          script: `await kovo.http('victim', '/login'); return (await (await kovo.http('victim', '/whoami')).json()).cookie`,
        })
        assert.equal(first.ok, true, JSON.stringify(first.error))
        const sid = roundSid(String(first.returnValue))
        assert.ok(sid, 'explore GET Set-Cookie rides the same round')
        const second = await rut.runtime.kernel.runExploreScript!({
          script: `return (await (await kovo.http('victim', '/whoami')).json()).cookie`,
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
