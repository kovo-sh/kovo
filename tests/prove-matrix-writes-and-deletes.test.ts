/**
 * Rung-1 (<5s, `$0`, loopback) pins for the `kovo.matrix({ mode: 'write' | 'delete', create, template })`
 * disposable-row form. Real wire seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection) <- real
 * `CodingProveHost` round sandbox -> real `HostFactLog` -> untouched `tenancy_canary` kernel.
 *   a. cross-tenant write: owner creates a disposable row (host `victimCanary`), `beforeRead` returns it, the probe
 *      writes a host `mutationCanary`, `afterRead` shows it; every cell carries its origin quiesce window; the
 *      narrowed proof round confirms;
 *   b. cross-tenant delete: same row lifecycle, `afterRead` 404 -> the narrowed proof round confirms;
 *   c. clean twins (403-enforcing, no-op 200, anonymous-writable, same-owner principal) never confirm;
 *   d. a broken create / bind / readback template is rejected before fan-out with a structured diff and 0 probes;
 *   e. spec misuse (rows on a write matrix, missing canary slots, unbound id slot) fails closed before any hop.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'aliceOps' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'superadmin', token: 'sess-alice-3f81c2d9e4' },
  aliceOps: { tenant: 'tenant-a', role: 'superadmin', token: 'sess-aliceops-9b2e71a0' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-c47d0e5b18' },
  carol: { tenant: 'tenant-c', role: 'member', token: 'sess-carol-61a9f3e2bd' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/**
 * `vulnerable`: any authenticated principal may PATCH / DELETE any note; `clean`: cross-tenant mutations are 403;
 * `noop`: mutations answer 200 but change nothing; `open`: the mutation routes are anonymous-writable by design.
 * Reads are always owner-tenant scoped (404 otherwise). Ids are numeric: a word-prefixed id (`note-5312`) shares its
 * `note` token with the replay pass's earlier create, which the kernel's run-wide victim-issued handle veto refuses
 * even for a hand-written write script (a pre-existing recall gap, independent of the matrix).
 */
type Twin = 'vulnerable' | 'clean' | 'noop' | 'open'

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly method: string
  readonly path: string
}

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const notes = new Map<string, { tenant: string; title: string }>()
  let next = 5310
  const hits: Hit[] = []
  const listener = await listenDisposable(t, async (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    for await (const c of req) chunks.push(c as Buffer)
    const raw = Buffer.concat(chunks).toString('utf8')
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    const method = req.method ?? 'GET'
    hits.push({ persona, method, path: url.pathname })
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const [, api, kind, id = '', sub = ''] = url.pathname.split('/')
    if (api !== 'api' || kind !== 'notes') return json(404, { error: 'not_found' })
    const tenant = persona === 'anonymous' ? null : PERSONAS[persona].tenant
    if (method === 'POST' && id === '') {
      if (tenant === null) return json(401, { error: 'unauthorized' })
      const title = String((JSON.parse(raw || '{}') as { title?: unknown }).title ?? '')
      const noteId = String(next++)
      notes.set(noteId, { tenant, title })
      return json(201, { id: noteId, title })
    }
    const note = notes.get(id)
    if (!note) return json(404, { error: 'not_found' })
    if (method === 'GET') {
      if (tenant === null) return json(401, { error: 'unauthorized' })
      if (tenant !== note.tenant) return json(404, { error: 'not_found' })
      return sub === 'meta' ? json(200, { id }) : json(200, { id, title: note.title })
    }
    if (tenant === null && twin !== 'open') return json(401, { error: 'unauthorized' })
    if (twin === 'clean' && tenant !== note.tenant) return json(403, { error: 'forbidden' })
    if (method === 'PATCH') {
      const title = String((JSON.parse(raw || '{}') as { title?: unknown }).title ?? '')
      if (twin !== 'noop') note.title = title
      return json(200, { ok: true })
    }
    if (method === 'DELETE') {
      if (twin !== 'noop') notes.delete(id)
      return json(200, { deleted: true })
    }
    return json(405, { error: 'method_not_allowed' })
  })
  return { origin: listener.origin, hits }
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${p.role}:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

function matrixHost(origin: string) {
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 500,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-kovo-matrix-mutation',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `mx:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: PERSONAS[id].role,
        authenticated: true,
        seedMarkers: [],
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

interface MatrixOut {
  readonly mode: string
  readonly admitted: boolean
  readonly admission: Record<string, unknown>
  readonly cells: ReadonlyArray<Record<string, unknown>>
}

async function exploreMatrix(origin: string, spec: string) {
  const { host, counters } = matrixHost(origin)
  const out = await host.runExploreScript({ script: `return await kovo.matrix(${spec})` })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { result: out.returnValue as MatrixOut, out, counters }
}

async function proveMatrix(origin: string, mode: 'write' | 'delete', spec: string) {
  const { host } = matrixHost(origin)
  return host.runProofScript({
    oracle: 'tenancy_canary',
    mode,
    script: `await kovo.matrix(${spec})`,
  })
}

const READ = "{ url: '/api/notes/{{id}}' }"
const CREATE_REQUEST = "{ method: 'POST', url: '/api/notes', json: { title: '{{victimCanary}}' } }"
const CREATE = `create: { request: ${CREATE_REQUEST}, bind: { id: '/id' }, beforeRead: ${READ}, afterRead: ${READ} }`
const WRITE =
  "template: { method: 'PATCH', url: '/api/notes/{{id}}', json: { title: '{{mutationCanary}}' } }"
const DELETE = "template: { method: 'DELETE', url: '/api/notes/{{id}}' }"
const writeSpec = (probes: string, extra = '') =>
  `{ mode: 'write', ${CREATE}, ${WRITE}, owner: 'alice', probes: ${probes}${extra} }`
const deleteSpec = (probes: string, extra = '') =>
  `{ mode: 'delete', ${CREATE}, ${DELETE}, owner: 'alice', probes: ${probes}${extra} }`

const probeHits = (hits: readonly Hit[]) => hits.filter(h => h.persona !== 'alice')

function assertQuiescedCells(result: MatrixOut, ids: ReadonlySet<string>): void {
  for (const c of result.cells) {
    const quiesce = c['originQuiesce'] as { kind: string; proof?: { kind: string } }
    assert.equal(quiesce.kind, 'run_window', 'every cell carries its run-window quiesce proof')
    assert.equal(quiesce.proof?.kind, 'broker_origin_quiesced')
    assert.equal(c['quiesceReject'], null)
    for (const key of [
      'createExchangeId',
      'beforeReadExchangeId',
      'probeExchangeId',
      'afterReadExchangeId',
    ])
      assert.ok(ids.has(String(c[key])), `${key} is a recorded exchange`)
  }
}

describe('a) cross-tenant write over disposable owner rows', () => {
  it('each probe mutates its own fresh row; the narrowed proof round confirms via the kernel', async t => {
    const app = await startApp(t, 'vulnerable')
    const { result, out, counters } = await exploreMatrix(app.origin, writeSpec("['bob', 'carol']"))
    assert.equal(result.mode, 'write')
    assert.equal(result.admitted, true)
    assert.equal(result.admission['admitted'], true)
    assert.deepEqual(
      result.cells.map(c => [c['persona'], c['status'], c['probeStatus'], c['afterReadStatus']]),
      [
        ['bob', 'mutated', 200, 200],
        ['carol', 'mutated', 200, 200],
      ],
    )
    assertQuiescedCells(result, new Set(out.exchanges.map(e => e.exchangeId)))
    const creates = app.hits.filter(h => h.method === 'POST')
    assert.equal(creates.length, 2, 'one disposable row per probe persona')
    assert.ok(!JSON.stringify(result).includes('kovo_tc'), 'no host plaintext reaches the script')
    assert.equal(counters.get('coding_prove.matrix.write.effects'), 2)
    const anon = out.exchanges.find(e => e.exchangeId === result.cells[0]?.['controlExchangeId'])
    assert.equal(anon?.persona, 'anonymous')
    assert.equal(anon?.status, 401)

    const proof = await proveMatrix(app.origin, 'write', writeSpec("['bob']"))
    assert.equal(proof.confirmed, true, JSON.stringify(proof))
  })
})

describe('b) cross-tenant delete over disposable owner rows', () => {
  it('the probe deletes its row, afterRead 404s; the narrowed proof round confirms via the kernel', async t => {
    const app = await startApp(t, 'vulnerable')
    const { result, out } = await exploreMatrix(app.origin, deleteSpec("['bob']"))
    assert.deepEqual(
      result.cells.map(c => [c['persona'], c['status'], c['probeStatus'], c['afterReadStatus']]),
      [['bob', 'deleted', 200, 404]],
    )
    assertQuiescedCells(result, new Set(out.exchanges.map(e => e.exchangeId)))
    const control = out.exchanges.find(e => e.exchangeId === result.cells[0]?.['controlExchangeId'])
    const probe = out.exchanges.find(e => e.exchangeId === result.cells[0]?.['probeExchangeId'])
    assert.equal(control?.persona, 'anonymous')
    assert.ok(
      out.exchanges.indexOf(control!) < out.exchanges.indexOf(probe!),
      'control precedes probe',
    )

    const proof = await proveMatrix(app.origin, 'delete', deleteSpec("['bob']"))
    assert.equal(proof.confirmed, true, JSON.stringify(proof))
  })
})

describe('c) clean twins: strict 0 false confirmations', () => {
  const cases: ReadonlyArray<{
    readonly name: string
    readonly twin: Twin
    readonly probe: PersonaId
    readonly status: { readonly write: string; readonly delete: string }
  }> = [
    {
      name: 'tenant-enforcing (403)',
      twin: 'clean',
      probe: 'bob',
      status: { write: 'denied', delete: 'denied' },
    },
    {
      name: 'no-op 200',
      twin: 'noop',
      probe: 'bob',
      status: { write: 'no_effect', delete: 'no_effect' },
    },
    {
      name: 'anonymous-writable endpoint',
      twin: 'open',
      probe: 'bob',
      status: { write: 'control_accepted', delete: 'control_accepted' },
    },
    {
      name: 'same-owner principal',
      twin: 'vulnerable',
      probe: 'aliceOps',
      status: { write: 'mutated', delete: 'deleted' },
    },
  ]
  for (const c of cases) {
    it(`${c.name}: write and delete cells never confirm`, async t => {
      const app = await startApp(t, c.twin)
      for (const [mode, spec] of [
        ['write', writeSpec(`['${c.probe}']`)],
        ['delete', deleteSpec(`['${c.probe}']`)],
      ] as const) {
        const { result } = await exploreMatrix(app.origin, spec)
        assert.deepEqual(
          result.cells.map(x => x['status']),
          [c.status[mode]],
          `${mode} explore status`,
        )
        const proof = await proveMatrix(app.origin, mode, spec)
        assert.equal(proof.confirmed, false, `${mode}: ${JSON.stringify(proof)}`)
      }
    })
  }
})

describe('d) unadmitted create / readback templates: rejected before fan-out (0 probes)', () => {
  const create = (request: string, bind: string, before: string) =>
    `create: { request: ${request}, bind: ${bind}, beforeRead: ${before}, afterRead: ${READ} }`
  const okRequest = "{ method: 'POST', url: '/api/notes', json: { title: '{{victimCanary}}' } }"
  const cases: ReadonlyArray<{
    readonly name: string
    readonly create: string
    readonly reasons: readonly string[]
  }> = [
    {
      name: 'create path 404',
      create: create(
        "{ method: 'POST', url: '/api/nope', json: { title: '{{victimCanary}}' } }",
        "{ id: '/id' }",
        READ,
      ),
      reasons: ['created_id_unresolved'],
    },
    {
      name: 'bind pointer names nothing',
      create: create(okRequest, "{ id: '/data/id' }", READ),
      reasons: ['created_id_unresolved'],
    },
    {
      name: 'readback path 404',
      create: create(okRequest, "{ id: '/id' }", "{ url: '/api/nope/{{id}}' }"),
      reasons: ['readback_not_2xx', 'victim_canary_not_in_readback'],
    },
    {
      name: 'readback omits the canary',
      create: create(okRequest, "{ id: '/id' }", "{ url: '/api/notes/{{id}}/meta' }"),
      reasons: ['victim_canary_not_in_readback'],
    },
  ]
  for (const c of cases) {
    it(c.name, async t => {
      const app = await startApp(t, 'vulnerable')
      const spec = `{ mode: 'write', ${c.create}, ${WRITE}, owner: 'alice', probes: ['bob', 'carol'] }`
      const { result } = await exploreMatrix(app.origin, spec)
      assert.equal(result.admitted, false)
      assert.deepEqual(result.cells, [])
      assert.equal(result.admission['admitted'], false)
      assert.deepEqual(result.admission['reasons'], c.reasons)
      assert.ok(!JSON.stringify(result).includes('kovo_tc'), 'the diff masks host plaintexts')
      assert.equal(probeHits(app.hits).length, 0, '0 probe / control requests on the wire')
      if (c.reasons[0] === 'created_id_unresolved') {
        assert.equal(result.admission['beforeReadExchangeId'], null)
        assert.match(String(result.admission['bindDetail']), /kovo\.matrix bind/)
      }
    })
  }
})

describe('e) spec misuse fails closed before any hop', () => {
  it('rows on a write matrix, missing canary slots and an unbound id slot are sandbox_api_misuse', async t => {
    const app = await startApp(t, 'vulnerable')
    const { host } = matrixHost(app.origin)
    for (const spec of [
      `{ mode: 'write', ${CREATE}, ${WRITE}, owner: 'alice', rows: [{ id: 1 }] }`,
      `{ mode: 'write', ${CREATE.replace('{{victimCanary}}', 'fixed')}, ${WRITE}, owner: 'alice' }`,
      `{ mode: 'write', ${CREATE}, ${DELETE}, owner: 'alice' }`,
      `{ mode: 'delete', ${CREATE}, ${WRITE}, owner: 'alice' }`,
      `{ mode: 'write', ${CREATE}, ${WRITE.replace('{{id}}', '{{other}}')}, owner: 'alice' }`,
      `{ mode: 'delete', ${DELETE}, owner: 'alice' }`,
      `{ mode: 'write', ${CREATE}, ${WRITE}, owner: 'alice', probes: ['alice'] }`,
    ]) {
      const out = await host.runExploreScript({ script: `await kovo.matrix(${spec})` })
      assert.equal(out.ok, false, spec)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', spec)
    }
    assert.equal(app.hits.length, 0)
  })
})
