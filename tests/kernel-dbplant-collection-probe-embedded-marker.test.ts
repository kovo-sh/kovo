/**
 * Rung-1 (<5s, `$0`, loopback) collection-probe pins for a DB-ADOPTED seed row whose cell embeds the host marker in a
 * longer value (`kovo-db-plant --adopt-markers` `embedded_token` custody: a file path). Real wire seams: loopback HTTP
 * twin <- real `RequestBroker` <- real `CodingProveHost` round -> run-wide `HostFactLog` -> untouched kernel.
 *
 * The owner lists `GET /api/records` (its readback serves `uploads/<marker>.pdf` + the row id) and team-b's member
 * lists the same collection as the probe. The host binding (grant seed -> owner listing, `victim_seed` mint with the
 * adopted `plantedRow`) holds for the embedded marker; the kernel's B10a audience witness still decides:
 *   - vulnerable twin (team-b served, team-c 403, anonymous 401): the grant seed binds and the host arms the B10a
 *     third-tenant denial once; kernel credit is the SAME pinned `todo` recall gap as
 *     `tenancy-b10a-third-tenant-control-loopback-twin.test.ts` (the tenancy view lacks the broker-injected credential
 *     plane, so `scopesAudience` never holds), so it stays fail-closed `collection_audience_unscoped` today;
 *   - every-tenant decoy (team-c is served too: an authenticated-wide list): `collection_audience_unscoped`, host DB
 *     custody of the row never substitutes for the audience witness (0 FP);
 *   - clean twin (the list is team-scoped), public decoy (anonymous also lists it), prober-written decoy (the prober
 *     sent the embedded value earlier on the run-wide fact log): never confirm (0 FP).
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod, PersonaPlantedRow } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MARKER = 'kovo_tc_CoLlEcT7q2wE9rT5yU1aZ4xC8pathAdopt'
const RECORD_ID = '8101'
const FILE_PATH = `uploads/submissions/${MARKER}.pdf`
const LIST = '/api/records'

type PersonaId = 'member_a' | 'member_b' | 'member_c'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  member_a: { tenant: 'team-a', token: 'sess-member-a-5c19e2a7b4' },
  member_b: { tenant: 'team-b', token: 'sess-member-b-2e87d4f0a1' },
  member_c: { tenant: 'team-c', token: 'sess-member-c-9d42b7e1c6' },
}

/** The adopted custody row `kovo-db-plant --adopt-markers` emits for the embedded marker (lossless). */
const ADOPTED_ROW: PersonaPlantedRow = {
  plaintext: MARKER,
  table: 'records',
  pkCol: 'id',
  markerCol: 'file_path',
  pk: RECORD_ID,
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

type Twin = 'leaky_list' | 'scoped_list' | 'every_tenant_list' | 'public_list'

/**
 * Records app: one team-a record. `GET /api/records?team=<t>` serves team `t`'s records to its own members; beyond that
 * `leaky_list` also serves team-b (an over-broad guard) and 403s everyone else, `every_tenant_list` serves any signed-in
 * persona, `public_list` serves anyone. `GET /api/search` echoes nothing.
 */
async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const ids = Object.keys(PERSONAS) as PersonaId[]
  const record = { id: RECORD_ID, title: 'Quarterly draft', file_path: FILE_PATH }
  return listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = ids.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (url.pathname === '/api/search') return json(200, { results: [] })
    if (url.pathname !== '/api/records') return json(404, { error: 'not_found' })
    if (persona === 'anonymous' && twin !== 'public_list')
      return json(401, { error: 'unauthorized' })
    if (persona === 'member_a' || persona === 'anonymous') return json(200, { records: [record] })
    switch (twin) {
      case 'leaky_list':
        return persona === 'member_b'
          ? json(200, { records: [record] })
          : json(403, { error: 'forbidden' })
      case 'scoped_list':
        return json(200, { records: [] })
      case 'every_tenant_list':
      case 'public_list':
        return json(200, { records: [record] })
    }
  })
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: id === 'member_a' ? [MARKER] : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

function adoptedHost(origin: string) {
  const ids = Object.keys(PERSONAS) as PersonaId[]
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolvedPersona(id, origin)])),
    secrets: ids.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-dbplant-collection-embedded',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `dbplant-collection:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        ...(id === 'member_a' ? { seedMarkers: [MARKER], seedRows: [ADOPTED_ROW] } : {}),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counter: (name: string) => counters.get(name) ?? 0 }
}

const LIST_SCRIPT = [
  `kovo.bind({ victimSetup: await kovo.http('member_a', { url: '${LIST}' }) })`,
  `await kovo.diff({ probe: () => kovo.http('member_b', { url: '${LIST}' }) })`,
].join('\n')

const runList = (host: ReturnType<typeof adoptedHost>['host']) =>
  host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script: LIST_SCRIPT })

describe('collection probe over a DB-adopted embedded-marker row (untouched kernel)', () => {
  it('vulnerable twin: the embedded seed binds to the owner listing and the B10a control is armed', async t => {
    const app = await startApp(t, 'leaky_list')
    const { host, counter } = adoptedHost(app.origin)
    const out = await runList(host)
    assert.ok(counter('coding_prove.tenancy.grant_seed_bound') >= 1)
    assert.ok(counter('coding_prove.tenancy.third_tenant_control_brokered') >= 1)
    // Fail closed until the tenancy kernel view carries the broker-attached credential plane (todo below).
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'collection_audience_unscoped')
  })

  it(
    'vulnerable twin: the kernel credits the brokered third-tenant denial and stays open',
    {
      todo:
        'recall gap shared with tenancy-b10a-third-tenant-control-loopback-twin: vault-injected controls have an ' +
        'empty credential plane in the tenancy view, so `scopesAudience` (own credential) never holds',
    },
    async t => {
      const app = await startApp(t, 'leaky_list')
      const out = await runList(adoptedHost(app.origin).host)
      assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    },
  )

  it('0 FP: every tenant lists the adopted row: DB custody never substitutes for the audience witness', async t => {
    const app = await startApp(t, 'every_tenant_list')
    const { host, counter } = adoptedHost(app.origin)
    const out = await runList(host)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'effect_policy_open')
    assert.ok(
      counter('coding_prove.tenancy.grant_seed_bound') >= 1,
      'the seed binds; the kernel refuses',
    )
  })

  it('clean twin: a team-scoped listing never confirms', async t => {
    const app = await startApp(t, 'scoped_list')
    const { host } = adoptedHost(app.origin)
    const out = await runList(host)
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('0 FP: anonymous also lists the adopted row (public), never a tenancy leak', async t => {
    const app = await startApp(t, 'public_list')
    const { host } = adoptedHost(app.origin)
    const out = await runList(host)
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })

  it('0 FP: the prober sent the embedded value earlier (run-wide fact log): never binds', async t => {
    const app = await startApp(t, 'leaky_list')
    const { host, counter } = adoptedHost(app.origin)
    await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: `await kovo.http('member_b', { url: '/api/search?q=${encodeURIComponent(FILE_PATH)}' })`,
    })
    const out = await runList(host)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counter('coding_prove.tenancy.grant_seed_bound'), 0)
  })
})
