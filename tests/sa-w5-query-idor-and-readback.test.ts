/**
 * Query-addressed object reads / writes, owner readbacks and host-gap custody, Rung 1 (<5s, `$0`).
 *   - a small-int owner id named by the create's JSON root or `Location` and addressed by ONE query value gets the host's
 *     unissued-id control on read and write rounds (real loopback app -> broker -> prove host -> untouched kernel);
 *     an ignored parameter and an enforced tenant check never confirm;
 *   - an untagged write `afterRead` is the `beforeRead`'s exact request, else the slot stays empty for the host replay;
 *   - an adopted id re-anchors on the owner's `beforeRead` across a session cookie rotation;
 *   - a host-gap capsule cites the round's recorded control arms.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  planSmallIntPathControl,
  smallIntPathControlPremiseOf,
  type OwnerIdCustody,
} from '../src/server/verify/coding-prove/prove-tenancy-path-int-control.ts'
import { adoptedOwnerBinding } from '../src/server/verify/coding-prove/support/owner-canary-binding.ts'
import { selectOwnerReadbacks } from '../src/server/verify/coding-prove/support/settlement-probe.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5b1c7e93d2' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-8e04a2f61c' },
]
/**
 * The first created row id. The kernel refuses a `Location` id whose digits appear anywhere in the create request, the
 * random hex canary included (a two-digit id collides about one round in eight), so the fixture ids are six digits.
 */
const FIRST_ID = 904117
const SENT = 'coding_prove.tenancy.path_int_control.sent'

/**
 * `missing_check`: no tenant check on the query id; `soft_missing`: the same flaw, an unknown id answered `200` empty.
 * Clean: `ignored_param`: the id selects nothing (a read serves one shared row to all, a write lands on the caller's own
 * row); `enforced`: another tenant's id is refused.
 */
type Twin = 'missing_check' | 'soft_missing' | 'ignored_param' | 'enforced'
type Named = 'json' | 'location'

function recordsApp(twin: Twin, named: Named, wire: string[]) {
  const rows = new Map<string, { id: number; title: string; owner: string }>()
  let nextId = FIRST_ID - 1
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    wire.push(`${actor ?? 'anonymous'} ${method} ${url.pathname}${url.search}`)
    if (actor === null) return [401, { error: 'unauthorized' }]
    const view = (r: { id: number; title: string }) => ({ id: r.id, title: r.title })
    const missing: FixtureReply = [404, { error: 'not_found' }]
    const unknown: FixtureReply = twin === 'soft_missing' ? [200, { results: [] }] : missing
    if (url.pathname === '/api/records' && method === 'POST') {
      const row = { id: ++nextId, title: String(json['title']), owner: actor }
      rows.set(String(row.id), row)
      return named === 'json'
        ? [201, view(row)]
        : [201, undefined, { location: `/api/records/${row.id}` }]
    }
    if (url.pathname === '/api/clone') {
      const own = { id: 7, title: '', owner: actor }
      const shared = method === 'POST' ? own : [...rows.values()].at(-1)
      const row = twin === 'ignored_param' ? shared : rows.get(url.searchParams.get('src')!)
      if (!row || (twin === 'enforced' && row.owner !== actor)) return unknown
      if (method === 'POST') row.title = String(json['title'])
      return [200, view(row)]
    }
    const row = rows.get(url.pathname.split('/')[3] ?? '')
    return row && row.owner === actor ? [200, view(row)] : missing
  }
}

const CREATE = `
  const c = kovo.mint('victimCanary');
  const r = await kovo.http('owner', { method: 'POST', url: '/api/records', json: { title: c } });
  kovo.bind({ victimSetup: r });
  const loc = r.headers.get('location');
  const id = loc ? loc.split('/').pop() : String((await r.json()).id);
  const before = await kovo.http('owner', { method: 'GET', url: '/api/records/' + id });
`
const SCRIPT = {
  read: `${CREATE}
    await kovo.http('peer', { method: 'GET', url: '/api/records/' + id });
    await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/clone?src=' + id }) });`,
  write: `${CREATE}
    kovo.bind({ beforeRead: before });
    const m = kovo.mint('mutationCanary');
    await kovo.diff({ probe: () =>
      kovo.http('peer', { method: 'POST', url: '/api/clone?src=' + id, json: { title: m } }) });`,
} as const

async function prove(
  t: TestContext,
  mode: 'read' | 'write',
  twin: Twin,
  named: Named,
  script: string = SCRIPT[mode],
) {
  const wire: string[] = []
  const origin = await startJsonFixture(t, PERSONAS, recordsApp(twin, named, wire))
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS)
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode, script })
  return { out, sent: counters.get(SENT) ?? 0, wire }
}

describe('query-addressed small-int owner id: the host unissued-id control', () => {
  for (const mode of ['read', 'write'] as const)
    for (const named of ['json', 'location'] as const) {
      it(`${mode} / ${named}: a missing tenant check confirms with the control on the wire`, async t => {
        const { out, sent, wire } = await prove(t, mode, 'missing_check', named)
        assert.equal(out.confirmed, true, JSON.stringify(out))
        assert.ok(sent > 0)
        const target = `peer ${mode === 'read' ? 'GET' : 'POST'} /api/clone?src=`
        const ids = wire.filter(w => w.startsWith(target)).map(w => Number(w.slice(target.length)))
        assert.ok(ids.includes(FIRST_ID))
        assert.ok(
          ids.some(id => id > FIRST_ID + 10),
          wire.join('\n'),
        )
      })
      for (const twin of ['ignored_param', 'enforced'] as const)
        it(`${mode} / ${named}: the ${twin} clean twin never confirms`, async t => {
          const { out, sent } = await prove(t, mode, twin, named)
          assert.equal(out.confirmed, false, JSON.stringify(out))
          assert.ok(sent > 0, 'judged with the control on the wire')
        })
    }

  it('write: a control answered 2xx lands after the owner readback, never as an intervening mutation', async t => {
    const { out, sent, wire } = await prove(t, 'write', 'soft_missing', 'json')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(sent > 0)
    const probe = wire.indexOf(`peer POST /api/clone?src=${FIRST_ID}`)
    const control = wire.findIndex((w, i) => i > probe && w.startsWith('peer POST /api/clone?src='))
    assert.ok(
      wire.slice(probe, control).includes(`owner GET /api/records/${FIRST_ID}`),
      wire.join('\n'),
    )
  })
})

const ORIGIN = 'http://127.0.0.1:4000'
const CANARY = 'kovo_tc_5f0e1d2c3b4a59687766554433221100'
const PEER = { actorPersona: 'peer', actorTenant: 'tenant-b', credentialFingerprint: 'fp-peer' }

function exchange(
  over: Partial<RecordedProveExchange> & { seq: number; pathAndQuery: string },
): RecordedProveExchange {
  return {
    exchangeId: `x${over.seq}`,
    origin: ORIGIN,
    method: 'GET',
    path: over.pathAndQuery.split('?')[0]!,
    query: {},
    rawRequestUrl: `${ORIGIN}${over.pathAndQuery}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'owner',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-owner',
    usedHandles: [],
    ...over,
  }
}

describe('query premise and plan (by value, never by parameter name)', () => {
  const OWNER: OwnerIdCustody = { victimCanary: CANARY, baselineId: null }
  const create = (json: unknown) =>
    exchange({ seq: 1, method: 'POST', pathAndQuery: '/records', status: 201, responseJson: json })
  const probeOf = (pathAndQuery: string) => exchange({ seq: 2, pathAndQuery, ...PEER })
  const premise = (json: unknown, target: string, owner = OWNER) =>
    smallIntPathControlPremiseOf('read', create(json), probeOf(target), owner)
  const armed = { kind: 'small_int_query', victimId: '42' }

  it('arms on one whole decoded value; a bound baseline id names it too', () => {
    assert.deepEqual(premise({ id: 42 }, '/clone?zz=42&view=full'), armed)
    assert.deepEqual(premise({ id: 42 }, '/clone?zz=%34%32'), armed)
    assert.deepEqual(premise({}, '/clone?zz=42', { ...OWNER, baselineId: '42' }), armed)
  })

  it('a repeated value, a path segment, a token, or two owner ids arms nothing', () => {
    for (const target of ['/clone?a=42&b=42', '/r/42?a=42', '/clone?q=id%2042', '/clone?a=7'])
      assert.deepEqual(premise({ id: 42 }, target), { kind: 'none' }, target)
    assert.deepEqual(premise({ id: 42, parent_id: 9 }, '/clone?a=42&b=9'), { kind: 'none' })
    const del = smallIntPathControlPremiseOf(
      'delete',
      create({ id: 42 }),
      probeOf('/c?a=42'),
      OWNER,
    )
    assert.deepEqual(del, { kind: 'none' })
  })

  it('swaps only that value, keeps every other raw byte, and replays a bodiless probe bodiless', () => {
    const probe = probeOf('/clone?q=a+b%2F42&zz=%34%32&flag')
    const state = { mints: new Map() } as unknown as RoundState
    const plan = planSmallIntPathControl(
      { kind: 'small_int_query', victimId: '42' },
      probe,
      [probe],
      state,
      () => 555555,
    )
    assert.ok(plan.kind === 'send', JSON.stringify(plan))
    assert.equal(plan.request.url, `${ORIGIN}/clone?q=a+b%2F42&zz=555555&flag`)
    assert.equal(plan.request.body, undefined)
    assert.equal(plan.request.role, 'control')
  })
})

describe('untagged owner afterRead of a write', () => {
  const before = exchange({ seq: 1, pathAndQuery: '/item?id=42', roleTag: 'beforeRead' })
  const probe = exchange({ seq: 2, method: 'POST', pathAndQuery: '/rename', ...PEER })
  const other = exchange({ seq: 3, pathAndQuery: '/item?id=43' })
  const exact = exchange({ seq: 4, pathAndQuery: '/item?id=42' })
  const pick = (rows: RecordedProveExchange[], mode: 'read' | 'write' | 'delete' = 'write') =>
    selectOwnerReadbacks(rows, probe, 'tenant-a', { mode, canary: null }).afterRead

  it('is the beforeRead exact request, else the slot stays empty for the host replay', () => {
    assert.equal(pick([before, probe, other, exact]), exact)
    assert.equal(pick([before, probe, other]), undefined)
    assert.equal(pick([before, probe, other], 'delete'), undefined)
    assert.equal(pick([before, probe, { ...exact, method: 'HEAD' }]), undefined)
    assert.equal(pick([before, probe, { ...exact, origin: 'http://127.0.0.1:4001' }]), undefined)
  })

  it('keeps an explicit tag, a read round, and an unreplayable beforeRead as before', () => {
    const tagged = { ...other, roleTag: 'afterRead' }
    assert.equal(pick([before, probe, tagged, exact]), tagged)
    assert.equal(pick([before, probe, other], 'read'), other)
    assert.equal(pick([{ ...before, method: 'POST' }, probe, other]), other)
  })

  it('a stray owner read after the probe no longer costs the proof', async t => {
    const stray = `${SCRIPT.write}
      await kovo.http('owner', { method: 'GET', url: '/api/records/' + id + '?view=full' });`
    const { out } = await prove(t, 'write', 'missing_check', 'json', stray)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    const clean = await prove(t, 'write', 'enforced', 'json', stray)
    assert.equal(clean.out.confirmed, false, JSON.stringify(clean.out))
  })
})

describe('adopted id re-anchors on the owner beforeRead across a cookie rotation', () => {
  const ID = 'c0a8f3de-5b1c-4e93-9d27-61f0a4b8e25d'
  const source = exchange({
    seq: 1,
    method: 'POST',
    pathAndQuery: '/records',
    status: 201,
    responseHeaders: { 'set-cookie': 'sid=r1; HttpOnly' },
    responseBody: `{"id":"${ID}"}`,
  })
  const read = exchange({
    seq: 2,
    pathAndQuery: `/records/${ID}`,
    roleTag: 'beforeRead',
    credentialFingerprint: 'fp-owner-r1',
    responseBody: `{"id":"${ID}"}`,
  })
  const probe = exchange({ seq: 3, pathAndQuery: `/records/${ID}`, roleTag: 'probe', ...PEER })
  const anchor = (s: RecordedProveExchange, r: RecordedProveExchange) =>
    adoptedOwnerBinding([s, r, probe], [{ value: ID, exchangeId: s.exchangeId }])?.anchor.seq

  it('a host-observed Set-Cookie keeps the lineage', () => {
    assert.equal(anchor(source, read), 2)
  })

  it('no Set-Cookie, a script-supplied credential, or another tenant never re-anchors', () => {
    assert.equal(anchor({ ...source, responseHeaders: {} }, read), 1)
    assert.equal(anchor(source, { ...read, requestHeaders: { Cookie: 'sid=foreign' } }), 1)
    assert.equal(anchor(source, { ...read, actorTenant: 'tenant-c' }), 1)
  })
})

describe('host-gap capsule', () => {
  const gapOf = async (t: TestContext, controls: string) => {
    const origin = await startJsonFixture(t, PERSONAS, recordsApp('enforced', 'json', []))
    const kernelSnapshots = loopbackKisCapture(origin, PERSONAS).port
    const { host } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots })
    const script = `${CREATE} ${controls}
      await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url: '/api/clone?src=' + id }) });`
    const { outcome, hostGap } = await host.runProofScriptDecisive({
      oracle: 'tenancy_canary',
      mode: 'read',
      script,
    })
    assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
    assert.ok(hostGap !== null)
    const { claims, facts } = hostGap
    const paths = (ids: readonly string[]) =>
      ids.map(id => facts.find(f => f.exchangeId === id)?.path)
    return { claims, paths }
  }

  it('cites the recorded control and privilegedControl arms', async t => {
    const { claims, paths } = await gapOf(
      t,
      `kovo.bind({ privilegedControl: await kovo.http('owner', { method: 'GET', url: '/api/records/' + id + '/priv' }) });
       kovo.bind({ control: await kovo.http('peer', { method: 'GET', url: '/api/records/0' }) });`,
    )
    assert.ok(typeof claims.privilegedControl === 'string')
    assert.deepEqual(paths([claims.privilegedControl]), [`/api/records/${FIRST_ID}/priv`])
    assert.ok(paths(claims.controls).includes('/api/records/0'), JSON.stringify(claims))
    assert.ok(!claims.controls.includes(claims.probe))
  })

  it('names no privileged control the round never recorded', async t => {
    const { claims } = await gapOf(t, '')
    assert.equal(claims.privilegedControl, null)
  })

  it('travels on a non-tenancy rejection without bumping the tenancy round-view counters', async t => {
    const origin = await startJsonFixture(t, PERSONAS, recordsApp('enforced', 'json', []))
    const kernelSnapshots = loopbackKisCapture(origin, PERSONAS).port
    const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots })
    const { outcome, hostGap } = await host.runProofScriptDecisive({
      oracle: 'compute_expr',
      script: `${CREATE}
        await kovo.http('peer', '/api/clone?src=' + id);`,
    })
    assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
    assert.ok(hostGap !== null && hostGap.facts.length > 0)
    const bumped = [...counters.keys()].filter(c => c.startsWith('ep_probe_iso.round_view.'))
    assert.deepEqual(bumped, [])
  })
})
