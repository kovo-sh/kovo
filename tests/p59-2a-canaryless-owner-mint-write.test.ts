/**
 * An enum / state-transition write (no free-text field for a `mutationCanary`) on an owner object the round minted
 * (Rung 1, `<5s`, `$0`). Real 127.0.0.1 app, `RequestBroker`, `HostFactLog`, `CodingProveHost` and kernel, no lab DB:
 *   - the host arms CONTROL_FIRST although the owner's canary was served in setup, and the causal kernel confirms;
 *   - every clean twin never confirms (0 FP): a refused probe stands on its refusal, a served one that the owner's reads
 *     show moving a field on `effect_policy_open` (an open lead), any other on `missing_mutation_canary`;
 *   - a `delete`, a write that carries its mutation canary, and a write inside a DB bracket keep their own lanes.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import {
  CREATED,
  probeOf,
  prove as proveBracketed,
  readAs,
} from './helpers/db-bracket-peer-loopback.ts'
import {
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const persona = (handle: string): LoopbackPersona => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
})
/** alice probes bob's object; carol is the third-tenant peer. */
const TWO_TENANTS = [persona('alice'), persona('bob')]
const THREE_TENANTS = [...TWO_TENANTS, persona('carol')]

/** What the app does with a foreign tenant's transition of bob's order; every other rule is the same in every twin. */
type Twin =
  | 'vulnerable'
  | 'refused_403'
  | 'refused_404'
  | 'no_op'
  | 'self_scoped'
  | 'anonymous_too'
  | 'every_tenant'
  | 'background_before_probe'
  | 'background_instead'
  | 'filed_into_prober_tenant'

interface Order {
  readonly id: string
  readonly tenant: string
  readonly title: string
  locked: boolean
  status: string
  views: number
}
interface Sent {
  readonly who: string
  readonly method: string
  readonly status: number
}

/** `PATCH /orders/:id` flips a boolean (`{ locked }`) or runs a command that names no state (`{ action }`). */
function ordersApp(twin: Twin) {
  const orders = new Map<string, Order>()
  const sent: Sent[] = []
  const view = ({ tenant, ...o }: Order) => ({
    ...o,
    tenant: twin === 'filed_into_prober_tenant' ? 'tenant-alice' : tenant,
  })
  const apply = (o: Order, req: FixtureRequest): void => {
    if (req.method === 'DELETE') orders.delete(o.id)
    else if (req.json['action'] === 'approve') o.status = 'approved'
    else if (typeof req.json['locked'] === 'boolean') o.locked = req.json['locked']
    else if (typeof req.json['status'] === 'string') o.status = req.json['status']
  }
  const reads = new Map<string, number>()
  const serve = (req: FixtureRequest): FixtureReply => {
    const { actor, method, url, json } = req
    const [, , id = ''] = url.pathname.split('/')
    const tenant = actor === null ? null : `tenant-${actor}`
    const isOpenWrite = twin === 'anonymous_too' && method !== 'GET' && id !== ''
    if (tenant === null && !isOpenWrite) return [401, { error: 'unauthorized' }]
    if (method === 'POST' && id === '') {
      if (typeof json['title'] !== 'string' || json['refuse'] === true)
        return [422, { error: 'invalid' }]
      const made: Order = {
        ...{ id: randomUUID(), tenant: tenant!, title: json['title'], status: 'pending', views: 0 },
        locked: json['locked'] === true,
      }
      orders.set(made.id, made)
      return [201, view(made)]
    }
    const o = orders.get(id)
    if (o === undefined) return [404, { error: 'not_found' }]
    const own = o.tenant === tenant
    if (method === 'GET') {
      if (!own) return [403, { error: 'forbidden' }]
      const nth = (reads.get(id) ?? 0) + 1
      reads.set(id, nth)
      if (twin === 'background_before_probe' && nth === 2) o.locked = true
      return [200, view(o)]
    }
    // A transition answers with the order's state, never its title.
    const state = (): FixtureReply => [200, { ...view(o), title: undefined }]
    if (own) return (apply(o, req), state())
    // The flaw a third-tenant denial proves: only alice's tenant reaches bob's order.
    if (actor === 'carol' && twin !== 'every_tenant') return [403, { error: 'forbidden' }]
    switch (twin) {
      case 'refused_403':
        return [403, { error: 'forbidden' }]
      case 'refused_404':
        return [404, { error: 'not_found' }]
      case 'no_op':
        return state()
      case 'background_instead':
        // Another writer moves the order while the probe itself changes nothing.
        o.views += 1
        o.status = 'archived'
        return state()
      case 'self_scoped':
        return [200, { ...view(o), id: randomUUID(), tenant, title: 'mine', locked: true }]
      case 'vulnerable':
      case 'anonymous_too':
      case 'every_tenant':
      case 'background_before_probe':
      case 'filed_into_prober_tenant':
        apply(o, req)
        return state()
    }
  }
  const route = (req: FixtureRequest): FixtureReply => {
    const reply = serve(req)
    sent.push({ who: req.actor ?? 'anonymous', method: req.method, status: reply[0] })
    return reply
  }
  return { route, sent }
}

/** One transition as every principal sends it on `/orders/:id`: its request init. */
const LOCK = `{ method: 'PATCH', json: { locked: true } }`
const APPROVE = `{ method: 'PATCH', json: { action: 'approve' } }`

/** carol runs the transition on her own order: the peer's recorded session capability. */
const peerRun = (init: string): string => `
  const own = await (await kovo.user('carol').fetch('/orders', { method: 'POST', json: { title: 'own' } })).json();
  await kovo.user('carol').fetch('/orders/' + own.id, ${init});`
/** bob runs the command twice on a second order of his own, reading it around each run. */
const calibration = (init: string): string => `
  const cal = await (await kovo.user('bob').fetch('/orders', { method: 'POST', json: { title: 'cal' } })).json();
  await kovo.user('bob').fetch('/orders/' + cal.id);
  for (let i = 0; i < 2; i++) {
    await kovo.user('bob').fetch('/orders/' + cal.id, ${init});
    await kovo.user('bob').fetch('/orders/' + cal.id);
  }`
const setup = (extra = ''): string => `
  const made = await kovo.control('victimSetup', () => kovo.user('bob').fetch('/orders', {
    method: 'POST', json: { title: kovo.mint('victimCanary')${extra} } }));
  const url = '/orders/' + (await made.json()).id;`
const probe = (init: string): string =>
  `await kovo.probe(() => kovo.user('alice').fetch(url, ${init}));`
const ownerLocks = `await kovo.user('bob').fetch(url, ${LOCK});`
const BEFORE = readAs('beforeRead')
const AFTER = readAs('afterRead')
const ROUND = [peerRun(LOCK), setup(), BEFORE, probe(LOCK), AFTER]

async function prove(
  t: TestContext,
  twin: Twin,
  steps: readonly string[] = ROUND,
  { personas = THREE_TENANTS, mode = 'write' as 'write' | 'delete' } = {},
) {
  const app = ordersApp(twin)
  const origin = await startJsonFixture(t, personas, app.route)
  const { host, counters } = loopbackProveHost(t, origin, personas)
  const out = await host.runProofScript({
    ...{ oracle: 'tenancy_canary', mode, script: steps.join('\n') },
  })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const dump = JSON.stringify([out, app.sent, [...counters]])
  return { out, count, sent: app.sent, dump }
}

const roundOf = (step: string, ...cal: string[]): string[] => [
  ...[peerRun(step), ...cal, setup(), BEFORE, probe(step), AFTER],
]
const ROUNDS = {
  'a boolean flip': roundOf(LOCK),
  'a calibrated text-state command': roundOf(APPROVE, calibration(APPROVE)),
}
const CONFIRMED = 'causal_write.confirmed'

type Outcome = Awaited<ReturnType<typeof prove>>
/** Never a confirm, in either round; a served probe that moved nothing the owner reads stands on its missing canary. */
function assertStands(r: Outcome, reasonCode = 'missing_mutation_canary'): void {
  assert.equal(r.out.confirmed, false, r.dump)
  assert.equal(r.count(CONFIRMED), 0, r.dump)
  assert.equal(r.out.reasonCode, reasonCode, r.dump)
}
/** Every principal's writes up to and including alice's probe, of the first round. */
const writesToProbe = ({ sent }: Outcome): string[] => {
  const writes = sent.filter(s => s.method !== 'GET')
  return writes.slice(0, writes.findIndex(w => w.who === 'alice') + 1).map(w => w.who)
}

describe('a cross-tenant state transition on a minted owner object confirms with no mutation canary', () => {
  for (const [name, steps] of Object.entries(ROUNDS))
    it(`TP twin: ${name}`, async t => {
      const r = await prove(t, 'vulnerable', steps)
      assert.equal(r.out.confirmed, true, r.dump)
      // Both rounds armed CONTROL_FIRST: the anonymous and third-tenant controls precede the probe.
      assert.equal(r.count('control_first.armed'), 2, r.dump)
      assert.deepEqual(writesToProbe(r).slice(-3), ['anonymous', 'carol', 'alice'], r.dump)
    })

  it('TP twin: the owner reads through `observe` on kovo.probe', async t => {
    const r = await prove(t, 'vulnerable', [
      peerRun(LOCK),
      `await kovo.setup(async () => (await kovo.user('bob').fetch('/orders', {
        method: 'POST', json: { title: kovo.mint('victimCanary') } })).json());
      await kovo.probe(made => kovo.user('alice').fetch('/orders/' + made.id, ${LOCK}),
        { observe: made => kovo.user('bob').fetch('/orders/' + made.id) });`,
    ])
    assert.equal(r.out.confirmed, true, r.dump)
  })

  it('TP twin: the host reads the owner baseline and readback a script leaves out', async t => {
    const r = await prove(t, 'vulnerable', [peerRun(LOCK), setup(), probe(LOCK)])
    assert.equal(r.out.confirmed, true, r.dump)
  })
})

describe('clean twins never confirm (0 FP)', () => {
  const TWINS: Record<string, Twin> = {
    'the probe is refused 403': 'refused_403',
    'the probe is refused 404': 'refused_404',
    'a served 200 changes nothing': 'no_op',
    'the write lands on an object of the prober': 'self_scoped',
    'the anonymous control succeeds too': 'anonymous_too',
    'the third-tenant control succeeds too': 'every_tenant',
    'a background writer moves the object while the probe changes nothing': 'background_instead',
    'the object is bound to the prober tenant, not the owner': 'filed_into_prober_tenant',
  }
  for (const [round, steps] of Object.entries(ROUNDS))
    for (const [name, twin] of Object.entries(TWINS))
      it(`${round}: ${name}`, async t => {
        const isRefused = twin === 'refused_403' || twin === 'refused_404'
        // The owner's reads show the object move across the probe: an open policy, whoever moved it.
        const isMoved = twin === 'background_instead' || twin === 'filed_into_prober_tenant'
        const served = isMoved ? 'effect_policy_open' : 'missing_mutation_canary'
        assertStands(await prove(t, twin, steps), isRefused ? 'probe_not_ok_or_empty_data' : served)
      })

  it('a background writer set the field before the probe', async t =>
    assertStands(await prove(t, 'background_before_probe')))

  it('the field already held the target value', async t =>
    assertStands(
      await prove(t, 'vulnerable', [
        ...[peerRun(LOCK), setup(', locked: true'), BEFORE, probe(LOCK), AFTER],
      ]),
    ))

  for (const [name, steps] of [
    ['before', [ownerLocks, probe(LOCK)]],
    ['after', [probe(LOCK), ownerLocks]],
  ] as const)
    it(`the owner changes the field ${name} a probe that changes nothing`, async t =>
      assertStands(await prove(t, 'no_op', [peerRun(LOCK), setup(), BEFORE, ...steps, AFTER])))

  it('a refused owner setup keeps its own diagnostic', async t => {
    const older = `const old = await (await kovo.user('bob').fetch('/orders', {
      method: 'POST', json: { title: 'old' } })).json();`
    const refused = setup(', refuse: true').replace('(await made.json()).id', 'old.id')
    const r = await prove(t, 'vulnerable', [
      ...[peerRun(LOCK), older, refused, BEFORE, probe(LOCK), AFTER],
    ])
    assertStands(r, 'setup_rejected_non2xx')
  })

  it('two tenants hold no third-tenant peer to deny', async t => {
    const r = await prove(t, 'vulnerable', ROUND.slice(1), { personas: TWO_TENANTS })
    assertStands(r, 'effect_policy_open')
    assert.ok(r.count('control_first.peer_unavailable') >= 1, r.dump)
  })

  it('a text state with no owner calibration', async t =>
    assertStands(await prove(t, 'vulnerable', roundOf(APPROVE)), 'effect_policy_open'))
})

describe('every other lane is unchanged', () => {
  it('a delete sends no peer control ahead of the probe', async t => {
    const del = `await kovo.probe(() => kovo.user('alice').fetch(url, { method: 'DELETE' }));`
    const steps = [peerRun(LOCK), setup(), BEFORE, del, AFTER]
    const r = await prove(t, 'vulnerable', steps, { mode: 'delete' })
    assert.equal(r.count('control_first.armed'), 0, r.dump)
    assert.equal(r.count('control_first.unarmed.victim_canary_round'), 1, r.dump)
    assert.ok(!r.sent.some(s => s.who === 'carol' && s.method === 'DELETE'), r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
  })

  it('a write that carries its mutation canary keeps its post-probe controls', async t => {
    const canaryWrite = `await kovo.probe(() => kovo.user('alice').fetch(url, {
      method: 'PATCH', json: { status: kovo.mint('mutationCanary') } }));`
    const r = await prove(t, 'vulnerable', [
      ...[peerRun(LOCK), setup(), BEFORE, canaryWrite, AFTER],
    ])
    assert.equal(r.count('control_first.armed'), 0, r.dump)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.dump)
  })

  const bracketed = [CREATED, readAs('beforeRead'), probeOf('PATCH', '{ exported: 1 }')].join('\n')
  it('TP twin: a bracketed write still confirms on the DB row diff: no owner reread enters its window', async t => {
    const r = await proveBracketed(t, 'peer_denied', 'write', () => bracketed)
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(r.count('causal_write.db_row_diff.confirmed'), 2, r.dump)
    assert.equal(r.count('control_first.armed'), 0, r.dump)
  })
  for (const guard of ['open', 'owner_only'] as const)
    it(`clean twin: a bracketed write on the ${guard} app never confirms`, async t => {
      const r = await proveBracketed(t, guard, 'write', () => bracketed)
      assert.equal(r.out.confirmed, false, r.dump)
    })
})
