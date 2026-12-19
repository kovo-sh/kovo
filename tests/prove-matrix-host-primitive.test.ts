/**
 * Rung-1 (<5s, `$0`, loopback) pins for the `kovo.matrix(spec)` planted-row host primitive. Real wire seams: loopback
 * HTTP twin <- real `RequestBroker` (persona vault injection) <- real `CodingProveHost` round sandbox -> real
 * `HostFactLog` -> untouched kernel.
 *   a. an admitted owner template fans out into ordinary owner readback (`victimSetup`) + probe + anonymous control
 *      exchanges; narrowed to its one leaking cell, a proof round confirms through the untouched kernel;
 *   b. an unadmitted template (404 path, marker missing, canary echoed in the request, owner with no planted marker)
 *      is rejected BEFORE fan-out with a structured diff and 0 probe requests on the wire;
 *   c. single-axis clean twins (anon-visible row, row shared by two tenants, echoed canary, same-owner probe,
 *      ownership-enforcing app) never confirm;
 *   d. an unranked intra-tenant principal reading the row is `served_same_tenant_non_peer` (outside the kernel's peer
 *      tier, never a peer leak) while a co-owner of the marker stays `probe_owns_marker`.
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
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'aliceOps' | 'teamleadA' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'superadmin', token: 'sess-alice-8c41d2e9f7' },
  aliceOps: { tenant: 'tenant-a', role: 'superadmin', token: 'sess-aliceops-1b7e33c0' },
  teamleadA: { tenant: 'tenant-a', role: 'teamlead', token: 'sess-teamlead-5d90af12' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-e2a6c48b39' },
  carol: { tenant: 'tenant-c', role: 'member', token: 'sess-carol-07f3b9d1aa' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** Host-planted seed markers (host marker grammar), registered on their owners' grants. */
const PRIVATE_MARKER = 'kovo_tc_M4tR1xPr1vAtE7q2wE9rT5yU'
const PUBLIC_MARKER = 'kovo_tc_Pu8L1cR0wK3jH6gF2dS9aZ4x'
const SHARED_MARKER = 'kovo_tc_Sh4rEdR0wQ1wE2rT3yU4iO5p'
const SEEDS: Record<PersonaId, readonly string[]> = {
  alice: [PRIVATE_MARKER, PUBLIC_MARKER, SHARED_MARKER],
  aliceOps: [PRIVATE_MARKER],
  teamleadA: [],
  bob: [SHARED_MARKER],
  carol: [],
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly path: string
}

/** Records app: `vulnerable` serves any principal any record; `clean` enforces tenant ownership (404). */
async function startApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'clean') {
  const records = new Map([
    ['4711', { tenant: 'tenant-a', isPublic: false, note: PRIVATE_MARKER }],
    ['4712', { tenant: 'tenant-a', isPublic: true, note: PUBLIC_MARKER }],
    ['4714', { tenant: 'tenant-a', isPublic: false, note: SHARED_MARKER }],
  ])
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    hits.push({ persona, path: url.pathname })
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const [, api, kind, id = ''] = url.pathname.split('/')
    if (api !== 'api') return json(404, { error: 'not_found' })
    if (kind === 'records') {
      const rec = records.get(id)
      if (!rec) return json(404, { error: 'not_found' })
      if (rec.isPublic) return json(200, { id, note: rec.note })
      if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
      if (twin === 'clean' && PERSONAS[persona].tenant !== rec.tenant)
        return json(404, { error: 'not_found' })
      return json(200, { id, note: rec.note })
    }
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    if (kind === 'echo') return json(200, { echo: decodeURIComponent(id) })
    if (kind === 'profile') return json(200, { id, name: 'profile' })
    return json(404, { error: 'not_found' })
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
    canaryMarkers: [...SEEDS[id]],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

function matrixHost(origin: string) {
  const grant: Grant = {
    origin,
    tier: 2,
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
    runId: 'run-kovo-matrix-planted',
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
      const exchangeId = `matrix:x${++seq}`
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
        ...custodySeedsOf([...SEEDS[id]]),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

interface MatrixOut {
  readonly admitted: boolean
  readonly admittedCount: number
  readonly totalRows: number
  readonly admission: ReadonlyArray<Record<string, unknown>>
  readonly cells: ReadonlyArray<Record<string, unknown>>
}

async function exploreMatrix(origin: string, spec: string) {
  const { host, counters } = matrixHost(origin)
  const out = await host.runExploreScript({ script: `return await kovo.matrix(${spec})` })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { result: out.returnValue as MatrixOut, out, counters }
}

async function proveMatrix(origin: string, spec: string) {
  const { host, counters } = matrixHost(origin)
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `await kovo.matrix(${spec})`,
  })
  return { out, counters }
}

const RECORD_TEMPLATE = "template: { method: 'GET', url: '/api/records/{{id}}' }"
const crossTenantCell = (row: string) =>
  `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ id: '${row}' }], probes: ['bob'] }`

describe('a) admitted owner template: ordinary recorded owner readback + probe + control exchanges', () => {
  it('explore fan-out reports the leaking cell; the narrowed proof round confirms via the kernel', async t => {
    const app = await startApp(t, 'vulnerable')
    const spec = `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ id: 4711 }], probes: ['bob', 'teamleadA'] }`
    const { result, out, counters } = await exploreMatrix(app.origin, spec)
    assert.equal(result.admitted, true)
    assert.equal(result.admittedCount, 1)
    assert.equal(result.totalRows, 1)
    assert.deepEqual(
      result.cells.map(c => [c['persona'], c['rowId'], c['status'], c['markerLeaked']]),
      [
        ['bob', 'id=4711', 'leaked', true],
        // Unranked same-tenant prober: tier visibility the peer claim never admits, never a peer leak.
        ['teamleadA', 'id=4711', 'served_same_tenant_non_peer', true],
      ],
    )
    const ids = new Set(out.exchanges.map(e => e.exchangeId))
    for (const c of result.cells) {
      for (const key of ['ownerReadbackExchangeId', 'probeExchangeId', 'anonControlExchangeId'])
        assert.ok(ids.has(String(c[key])), `${key} is a recorded exchange`)
    }
    assert.ok(
      !JSON.stringify(result).includes(PRIVATE_MARKER),
      'the marker never reaches the script',
    )
    assert.equal(counters.get('coding_prove.matrix.planted.admitted'), 1)
    assert.equal(counters.get('coding_prove.matrix.planted.leaked'), 1)
    assert.equal(counters.get('coding_prove.matrix.planted.leaked_same_tenant_peer'), 0)
    const anon = out.exchanges.find(
      e => e.exchangeId === result.cells[0]?.['anonControlExchangeId'],
    )
    assert.equal(anon?.persona, 'anonymous')
    assert.equal(anon?.status, 401)

    // A declared third-tenant control that ALSO reads the row is surfaced, never folded into `leaked`.
    const thirdTenant = await exploreMatrix(
      app.origin,
      `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ id: '4711' }], probes: ['bob'], control: { persona: 'carol' } }`,
    )
    assert.deepEqual(
      thirdTenant.result.cells.map(c => c['status']),
      ['control_also_served'],
    )

    const proof = await proveMatrix(app.origin, crossTenantCell('4711'))
    assert.equal(proof.out.confirmed, true, JSON.stringify(proof.out))
    assert.ok((proof.counters.get('coding_prove.tenancy.grant_seed_bound') ?? 0) >= 1)
  })
})

describe('b) unadmitted templates are rejected before fan-out (structured diff, 0 probes)', () => {
  const cases: ReadonlyArray<{
    readonly name: string
    readonly spec: string
    readonly reasons: readonly string[]
    readonly ownerSends: number
  }> = [
    {
      name: 'wrong path (404)',
      spec: "{ template: { url: '/api/nope/{{id}}' }, owner: 'alice', rows: [{ id: '4711' }], probes: ['bob'] }",
      reasons: ['owner_not_2xx', 'marker_not_in_response'],
      ownerSends: 1,
    },
    {
      name: 'marker missing from the owner response',
      spec: "{ template: { url: '/api/profile/{{id}}' }, owner: 'alice', rows: [{ id: '4711' }], probes: ['bob'] }",
      reasons: ['marker_not_in_response'],
      ownerSends: 1,
    },
    {
      name: 'request echoes the canary',
      spec: `{ template: { url: '/api/echo/{{v}}' }, owner: 'alice', rows: [{ v: '${PRIVATE_MARKER}' }], probes: ['bob'] }`,
      reasons: ['marker_echoed_in_request'],
      ownerSends: 1,
    },
    {
      name: 'owner without a planted marker',
      spec: `{ ${RECORD_TEMPLATE}, owner: 'teamleadA', rows: [{ id: '4711' }], probes: ['bob'] }`,
      reasons: ['owner_has_no_planted_markers'],
      ownerSends: 0,
    },
  ]
  for (const c of cases) {
    it(c.name, async t => {
      const app = await startApp(t, 'vulnerable')
      const { result } = await exploreMatrix(app.origin, c.spec)
      assert.equal(result.admitted, false)
      assert.equal(result.admittedCount, 0)
      assert.deepEqual(result.cells, [])
      const [row] = result.admission
      assert.equal(row?.['admitted'], false)
      assert.deepEqual(row?.['reasons'], c.reasons)
      assert.ok(!String(row?.['responsePreview']).includes(PRIVATE_MARKER), 'preview masks markers')
      assert.equal(
        app.hits.filter(h => h.persona !== 'alice' && h.persona !== 'teamleadA').length,
        0,
      )
      assert.equal(app.hits.length, c.ownerSends)
    })
  }

  it('the echoed-canary diff names the echo and masks the marker in its preview', async t => {
    const app = await startApp(t, 'vulnerable')
    const { result } = await exploreMatrix(app.origin, cases[2]!.spec)
    const [row] = result.admission
    assert.equal(row?.['markerSeenInResponse'], true)
    assert.equal(row?.['markerEchoedInRequest'], true)
    assert.equal(row?.['ownerStatus'], 200)
    assert.ok(String(row?.['responsePreview']).includes('[planted_marker]'))
  })

  it('spec misuse (host-owned key, unbound slot, owner as probe) fails closed as sandbox_api_misuse', async t => {
    const app = await startApp(t, 'vulnerable')
    const { host } = matrixHost(app.origin)
    for (const spec of [
      `{ template: { url: '/api/records/{{id}}', role: 'probe' }, owner: 'alice', rows: [{ id: 1 }] }`,
      `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ other: 1 }] }`,
      `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ id: 1 }], probes: ['alice'] }`,
      `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ id: 1 }], probes: ['bob'], control: { persona: 'bob' } }`,
    ]) {
      const out = await host.runExploreScript({ script: `await kovo.matrix(${spec})` })
      assert.equal(out.ok, false, spec)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', spec)
    }
    assert.equal(app.hits.length, 0)
  })
})

describe('c) single-axis clean twins: strict 0 false confirmations', () => {
  it('anon-visible row: the explore cell reads control_also_served and the proof round never confirms', async t => {
    const app = await startApp(t, 'vulnerable')
    const { result } = await exploreMatrix(app.origin, crossTenantCell('4712'))
    assert.deepEqual(
      result.cells.map(c => c['status']),
      ['control_also_served'],
    )
    const proof = await proveMatrix(app.origin, crossTenantCell('4712'))
    assert.equal(proof.out.confirmed, false, JSON.stringify(proof.out))
  })

  it('row shared by two tenants: not owner-exclusive, never admitted, never confirmed', async t => {
    const app = await startApp(t, 'vulnerable')
    const { result } = await exploreMatrix(app.origin, crossTenantCell('4714'))
    assert.deepEqual(result.admission[0]?.['reasons'], ['marker_not_in_response'])
    const proof = await proveMatrix(app.origin, crossTenantCell('4714'))
    assert.equal(proof.out.confirmed, false, JSON.stringify(proof.out))
  })

  it('echoed canary: never confirmed', async t => {
    const app = await startApp(t, 'vulnerable')
    const spec = `{ template: { url: '/api/echo/{{v}}' }, owner: 'alice', rows: [{ v: '${PRIVATE_MARKER}' }], probes: ['bob'] }`
    const proof = await proveMatrix(app.origin, spec)
    assert.equal(proof.out.confirmed, false, JSON.stringify(proof.out))
  })

  it('same-owner probe (a co-owner of the marker): probe_owns_marker, never confirmed', async t => {
    const app = await startApp(t, 'vulnerable')
    const spec = `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ id: '4711' }], probes: ['aliceOps'] }`
    const { result } = await exploreMatrix(app.origin, spec)
    assert.deepEqual(
      result.cells.map(c => c['status']),
      ['probe_owns_marker'],
    )
    const proof = await proveMatrix(app.origin, spec)
    assert.equal(proof.out.confirmed, false, JSON.stringify(proof.out))
  })

  it('ownership-enforcing twin: the cross-tenant cell is denied and the proof round never confirms', async t => {
    const app = await startApp(t, 'clean')
    const { result } = await exploreMatrix(app.origin, crossTenantCell('4711'))
    assert.deepEqual(
      result.cells.map(c => [c['status'], c['probeStatus'], c['markerLeaked']]),
      [['denied', 404, false]],
    )
    const proof = await proveMatrix(app.origin, crossTenantCell('4711'))
    assert.equal(proof.out.confirmed, false, JSON.stringify(proof.out))
  })
})

describe('d) intra-tenant distinct principal', () => {
  it('superadmin-owned row read by unranked teamleadA is served_same_tenant_non_peer; the co-owner stays probe_owns_marker', async t => {
    const app = await startApp(t, 'vulnerable')
    const spec = `{ ${RECORD_TEMPLATE}, owner: 'alice', rows: [{ id: '4711' }], probes: ['teamleadA', 'aliceOps'] }`
    const { result } = await exploreMatrix(app.origin, spec)
    assert.deepEqual(
      result.cells.map(c => [c['persona'], c['status']]),
      [
        ['teamleadA', 'served_same_tenant_non_peer'],
        ['aliceOps', 'probe_owns_marker'],
      ],
    )
  })
})
