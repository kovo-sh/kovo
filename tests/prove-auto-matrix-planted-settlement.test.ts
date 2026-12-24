/**
 * Rung-1 (<5s, `$0`, loopback) pins for the auto-matrix planted-leak settlement ledger: every leak root-cause group the
 * host's planted-row sweep observes is filed through the untouched kernel and lands exactly ONE terminal counter
 * (`confirmed`, or `rejected` + its reason), never a summary-only `leaked > 0, confirmed = rejected = 0`. Real wire
 * seams: loopback HTTP twin <- real `RequestBroker` (persona vault injection) <- real `CodingProveHost` round -> real
 * `HostFactLog` -> untouched kernel.
 *   a. vulnerable twin, planted markers leaked on 2 route templates cross-tenant AND to a same-tenant peer: one
 *      representative proof per root-cause group (duplicate rows collapse), `confirmed >= 1`, and a sweep whose rows
 *      would spend the whole allowance still settles the leak it found first;
 *   b. clean twins (tenant-enforced with a shared tenant collection; a public route anonymous reads too): strict 0
 *      confirmations, every leak group a counted rejection;
 *   c. a `missing_host_victim_canary` round on a planted run names the planted owners, their marker counts (never
 *      the plaintext) and the planted form.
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

type PersonaId = 'alice' | 'dave' | 'bob'
const PERSONAS: Record<PersonaId, { tenant: string; role: string; token: string }> = {
  alice: { tenant: 'tenant-a', role: 'member', token: 'sess-alice-9c3e71b2d4' },
  dave: { tenant: 'tenant-a', role: 'member', token: 'sess-dave-0f84a6c3e1' },
  bob: { tenant: 'tenant-b', role: 'member', token: 'sess-bob-5d2b9e7a08' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** Route families whose items are alice's planted records (`/api/<kind>/<5100 + i>`, marker `<kind>:i`). */
const KINDS = ['records', 'files'] as const
type Kind = (typeof KINDS)[number]
const ROW_COUNT = 24
const markerOf = (kind: Kind, i: number) =>
  `kovo_tc_PlSt${kind === 'records' ? 'R' : 'F'}x${String(i).padStart(2, '0')}Rw7q2wE9rT5yU1`
const MARKERS = KINDS.flatMap(kind =>
  Array.from({ length: ROW_COUNT }, (_, i) => markerOf(kind, i)),
)

/**
 * `vulnerable`: any signed-in principal reads any item, a collection lists only the caller's own items; `clean`: tenant
 * ownership enforced (403) and the tenant collection lists every tenant item (a same-tenant peer is entitled);
 * `public`: every caller, anonymous included, reads any item.
 */
type Twin = 'vulnerable' | 'clean' | 'public'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

async function startApp(t: Pick<TestContext, 'after'>, twin: Twin) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const [, api, kindRaw = '', id = ''] = url.pathname.split('/')
    const kind = KINDS.find(k => k === kindRaw)
    const n = Number(id) - 5100
    const item = api === 'api' && kind !== undefined && n >= 0 && n < ROW_COUNT ? kind : undefined
    if (twin === 'public' && item !== undefined) return json(200, { id, note: markerOf(item, n) })
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    const owner = persona === 'alice'
    const sameTenant = PERSONAS[persona].tenant === 'tenant-a'
    if (api === 'api' && kind !== undefined && id === '') {
      const visible = owner || (twin === 'clean' && sameTenant)
      const listed = visible
        ? Array.from({ length: ROW_COUNT }, (_, i) => ({ id: 5100 + i, note: markerOf(kind, i) }))
        : []
      return json(200, { items: listed })
    }
    if (item === undefined) return json(404, { error: 'not_found' })
    if (twin === 'clean' && !sameTenant) return json(403, { error: 'forbidden' })
    return json(200, { id, note: markerOf(item, n) })
  })
  return { origin: listener.origin }
}

function resolvedPersona(id: PersonaId, origin: string, planted: boolean): ResolvedPersona {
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
    canaryMarkers: planted && id === 'alice' ? MARKERS : [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  script: string,
  opts: { readonly planted: boolean } = { planted: true },
) {
  const { origin } = await startApp(t, twin)
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin, opts.planted)])),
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
    runId: 'run-auto-matrix-planted-settlement',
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
      const exchangeId = `planted-settlement:x${++seq}`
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
        ...custodySeedsOf(opts.planted && id === 'alice' ? MARKERS : []),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  const counter = (name: string) => counters.get(`coding_prove.auto_matrix.${name}`) ?? 0
  const prefixed = (prefix: string) =>
    [...counters].filter(([k]) => k.startsWith(`coding_prove.auto_matrix.${prefix}`))
  return { out, counter, prefixed }
}

/** alice reads `reads` planted items; bob's ONE tagged probe misses on another route, so the round itself rejects. */
function ownerReadsScript(reads: ReadonlyArray<readonly [Kind, number]>): string {
  return [
    ...reads.map(([kind, i], at) =>
      at === 0
        ? `kovo.bind({ victimSetup: await kovo.http('alice', { url: '/api/${kind}/${5100 + i}' }) })`
        : `await kovo.http('alice', { url: '/api/${kind}/${5100 + i}' })`,
    ),
    `await kovo.diff({ probe: () => kovo.http('bob', { url: '/api/profile/me' }) })`,
  ].join('\n')
}

const TWO_ROUTES_TWO_ROWS: ReadonlyArray<readonly [Kind, number]> = [
  ['records', 0],
  ['records', 1],
  ['files', 0],
  ['files', 1],
]

/** Every leak group filed exactly once: `confirmed + rejected` equals the leak groups, each rejection with a reason. */
function assertEveryLeakGroupFiled(
  counter: (name: string) => number,
  prefixed: (prefix: string) => Array<[string, number]>,
) {
  const groups = counter('root_cause_groups')
  assert.equal(counter('confirmed') + counter('rejected'), groups)
  const reasons = prefixed('rejected.').reduce((n, [, v]) => n + v, 0)
  assert.equal(reasons, counter('rejected'), 'every rejection names its reason')
}

describe('a) vulnerable twin: every planted leak group is filed through the untouched kernel', () => {
  it('cross-tenant + same-tenant peer leaks on 2 routes: one proof per root-cause group, confirmed >= 1', async t => {
    const { out, counter, prefixed } = await prove(
      t,
      'vulnerable',
      ownerReadsScript(TWO_ROUTES_TWO_ROWS),
    )
    assert.equal(
      out.confirmed,
      false,
      'the probe missed and no representative sits on its endpoint',
    )
    assert.equal(counter('triggered'), 1)
    assert.equal(counter('cells_probed'), 8, '4 rows x {dave, bob}')
    assert.equal(
      counter('root_cause_groups'),
      4,
      '{records, files} x {leaked, leaked_same_tenant_peer}',
    )
    assert.equal(
      counter('peer_baseline.brokered'),
      2,
      'ONE peer representative per route, never per row',
    )
    assert.ok(counter('confirmed') >= 1, JSON.stringify(out.hint))
    assertEveryLeakGroupFiled(counter, prefixed)
    const hint = String(out.hint ?? '')
    for (const kind of KINDS) {
      assert.match(
        hint,
        new RegExp(`/api/${kind}/:id leaked rows=2 probes=bob kernel=confirmed`, 'u'),
      )
      assert.match(
        hint,
        new RegExp(`/api/${kind}/:id leaked_same_tenant_peer rows=2 probes=dave kernel=`, 'u'),
      )
    }
    assert.doesNotMatch(hint, /kernel=not_settled/u)
  })

  it('rows that would spend the whole allowance never starve the leak the first row found', async t => {
    const reads = Array.from({ length: ROW_COUNT }, (_, i) => ['records', i] as const)
    const { counter, prefixed } = await prove(t, 'vulnerable', ownerReadsScript(reads))
    assert.equal(
      counter('truncated.allowance_exhausted'),
      1,
      'the sweep still reached its allowance',
    )
    assert.equal(counter('root_cause_groups'), 2)
    assert.ok(counter('confirmed') >= 1)
    assert.equal(counter('rejected.unsettled.allowance_exhausted'), 0)
    assertEveryLeakGroupFiled(counter, prefixed)
  })
})

describe('b) clean twins: strict 0 confirmations, every leak group a counted rejection', () => {
  // kovo-twin-debt: vacuous:pre-rule-reject-pin
  it('tenant-enforced with a shared tenant collection: bob denied, the peer claim refuted', async t => {
    const { out, counter, prefixed } = await prove(
      t,
      'clean',
      ownerReadsScript(TWO_ROUTES_TWO_ROWS),
    )
    assert.equal(out.confirmed, false)
    assert.equal(counter('confirmed'), 0)
    assert.equal(counter('root_cause_groups'), 2, 'only the same-tenant peer read the marker')
    assert.equal(counter('rejected'), 2)
    assertEveryLeakGroupFiled(counter, prefixed)
    assert.match(
      String(out.hint ?? ''),
      /leaked_same_tenant_peer rows=2 probes=dave kernel=rejected:/u,
    )
  })

  // kovo-twin-debt: vacuous:pre-rule-reject-pin
  it('a public route anonymous reads too never confirms', async t => {
    const { out, counter, prefixed } = await prove(
      t,
      'public',
      ownerReadsScript(TWO_ROUTES_TWO_ROWS),
    )
    assert.equal(out.confirmed, false)
    assert.equal(counter('triggered'), 1)
    assert.equal(counter('confirmed'), 0)
    assertEveryLeakGroupFiled(counter, prefixed)
  })
})

describe('c) missing_host_victim_canary on a planted run names the existing planted markers', () => {
  // A served probe read is a foreign-seed / owner-first recovery row: a 404 probe leaves no planted readback.
  const PROBE_ONLY = `await kovo.diff({ probe: () => kovo.http('bob', { url: '/api/records/9999' }) })`

  it('the hint carries one structured planted-owner line (owners, marker counts, planted form)', async t => {
    const { out, counter } = await prove(t, 'vulnerable', PROBE_ONLY)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.equal(counter('skipped.no_planted_readback'), 1)
    assert.equal(counter('planted_anchor_hint'), 1)
    const hint = String(out.hint ?? '')
    assert.ok(
      hint.includes(
        `auto_matrix_planted: owner_readback=absent planted_owners=alice markers=${MARKERS.length} `,
      ),
      hint,
    )
    for (const marker of MARKERS) assert.ok(!hint.includes(marker), 'no owner marker plaintext')
    assert.ok(hint.includes('form=await owner.fetch(url) (kovo.users;'), hint)
    assert.ok(!hint.includes('kovo.matrix'), 'the retired member is never suggested')
    assert.ok(!hint.includes('planted_owners=dave') && !hint.includes('; bob '), 'owners only')
  })

  it('an unplanted run gets no planted-owner line', async t => {
    const { out, counter } = await prove(t, 'vulnerable', PROBE_ONLY, { planted: false })
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.equal(counter('planted_anchor_hint'), 0)
    assert.ok(!String(out.hint ?? '').includes('auto_matrix_planted'))
  })
})
