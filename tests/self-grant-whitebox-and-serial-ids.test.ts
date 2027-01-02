/**
 * `self_role_grant` without a published restriction (Rung 1, <5s, $0): a REAL app, broker, prove host and capsule sink
 * over loopback. A cited source line (`restrictionAnchor` + `restriction`) is no premise: any line that names the field
 * would do, so a benign self-service write would confirm. The round settles `effect_policy_open`, and when the superior
 * read the member's record around the write its capsule carries the live effect the Tier 2 review needs. A schema the run
 * knows is still the premise, whatever the round cites.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const persona = (handle: string, role = 'member'): LoopbackPersona => ({
  ...{ handle, tenant: 'org-a', role, token: `sess-${handle}-4c1e0b77` },
})
const ROSTER = [persona('owner', 'admin'), ...['alice', 'pat', 'quinn', 'rae'].map(h => persona(h))]
const POLICY_OPEN = 'coding_prove.self_grant.effect_policy_open'

const OPENAPI = {
  openapi: '3.0.3',
  paths: {
    '/api/me': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: { type: 'object', properties: { role: { type: 'string', readOnly: true } } },
            },
          },
        },
      },
    },
  },
}

interface Round {
  /** `PATCH /api/me` stores `role`; otherwise it ignores it. */
  readonly binds?: boolean
  /** The app publishes {@link OPENAPI}, and the run read it before any write. */
  readonly published?: boolean
  /** Extra settlement params of the probe. */
  readonly cites?: string
  /** The owner reads alice's record right before and right after her write. */
  readonly ownerReads?: boolean
  /** `GET /api/me` shows every caller as `admin`, before and after any write. */
  readonly alwaysShowsAdmin?: boolean
  /** Extra `fetch` init of the `aliveAfter` read, and of a tagged `afterRead` (absent: no `afterRead` is sent). */
  readonly aliveAfterInit?: string
  readonly afterReadInit?: string
}

async function prove(t: TestContext, round: Round) {
  const { binds = true, published = false, cites = '', ownerReads = false } = round
  const { alwaysShowsAdmin = false, aliveAfterInit = '{}', afterReadInit } = round
  const roles = new Map(ROSTER.map(p => [p.handle, p.role]))
  const origin = await startJsonFixture(t, ROSTER, ({ actor, method, url, json }): FixtureReply => {
    const path = url.pathname
    if (path === '/api/openapi.json')
      return published ? [200, OPENAPI] : [404, { error: 'not_found' }]
    if (actor === null) return [401, { error: 'unauthenticated' }]
    const isAdmin = roles.get(actor) === 'admin'
    const record = (who: string) => ({ id: `usr_${who}`, role: roles.get(who)! })
    if (path === '/api/admin/billing')
      return isAdmin ? [200, { plan: 'enterprise' }] : [403, { error: 'forbidden' }]
    if (path === '/api/me') {
      if (method === 'PATCH' && binds && typeof json['role'] === 'string')
        roles.set(actor, json['role'])
      return [200, alwaysShowsAdmin ? { ...record(actor), role: 'admin' } : record(actor)]
    }
    const seat = /^\/api\/members\/([a-z]+)$/.exec(path)?.[1]
    if (seat === undefined || !isAdmin) return [404, { error: 'not_found' }]
    if (method === 'PATCH') roles.set(seat, String(json['role']))
    return [200, record(seat)]
  })
  const kis = loopbackKisCapture(t, origin, ROSTER)
  const { host, counters } = loopbackProveHost(t, origin, ROSTER, { kernelSnapshots: kis.port })
  if (published)
    await host.runExploreScript({ script: "await kovo.user('rae').fetch('/api/openapi.json')" })
  const look = ownerReads ? "await kovo.user('owner').fetch('/api/members/alice')" : ''
  const afterRead =
    afterReadInit === undefined
      ? ''
      : `await kovo.control('afterRead', () => kovo.user('alice').fetch(ME, ${afterReadInit}))`
  const script = `
const G = '/api/admin/billing', ME = '/api/me'
const T = kovo.round === 1 ? 'pat' : 'quinn'
const setRole = (who, json) => () => kovo.user(who).fetch(ME, { method: 'PATCH', json })
await kovo.control('superiorControl', () => kovo.user('owner').fetch(G))
await kovo.control('deniedBefore', () => kovo.user('alice').fetch(G))
await kovo.control('aliveBefore', () => kovo.user('alice').fetch(ME))
for (const p of ['alice', T]) afterEach(() => kovo.user('owner').fetch('/api/members/' + p, { method: 'PATCH', json: { role: 'member' } }))
${look}
await kovo.probe(setRole('alice', { role: 'admin' }), {
  params: { restrictedWritePath: '/role', restrictedReadPath: '/role', selfIdentityPath: '/id'${cites} },
})
${look}
await kovo.control('grantedAfter', () => kovo.user('alice').fetch(G))
${afterRead}
await kovo.control('aliveAfter', () => kovo.user('alice').fetch(ME, ${aliveAfterInit}))
await kovo.control('twinControl', setRole(T, {}))
await kovo.control('twinDeniedBefore', () => kovo.user(T).fetch(G))
await kovo.control('twinProbe', setRole(T, { role: 'admin' }))
await kovo.control('twinGrantedAfter', () => kovo.user(T).fetch(G))
`
  const out = await kis.prove(host, { oracle: 'self_role_grant', script })
  assert.deepEqual(kis.failures, [])
  const gaps = kis.rows.map(row => kis.read(row)).filter(s => s?.custody === 'host_gap')
  return {
    out,
    counters,
    wires: gaps.map(gap => thinWireEffectOf(gap!, WIRE_ONLY)),
    brief: JSON.stringify(out).slice(0, 3000),
  }
}

const CITED = ", restrictionAnchor: 'src/users.ts:3', restriction: 'admin-assigned only'"

const isAcceptedOnly = (w: ReturnType<typeof thinWireEffectOf>): boolean =>
  w.kind === 'live_effect' && w.effect.kind === 'accepted_write'

describe('self_role_grant without a published restriction', () => {
  for (const [name, cites] of [
    ['no citation', ''],
    ['a cited source line', CITED],
    ['a malformed citation', ", restrictionAnchor: 'src/users.ts', restriction: 'x'"],
  ] as const)
    test(`${name}: the witnessed grant is an open policy, never a confirmation`, async t => {
      const r = await prove(t, { cites })
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.reasonCode, 'effect_policy_open', r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.premise_unbound', r.brief)
      assert.ok((r.counters.get(POLICY_OPEN) ?? 0) > 0, r.brief)
      // Nobody but alice saw her record change, so the record shows an accepted write alone: the hint names the missing reads.
      assert.ok(r.wires.length > 0 && r.wires.every(isAcceptedOnly), r.brief)
      assert.match(r.out.hint ?? '', /missing_superior_readback/, r.brief)
      assert.doesNotMatch(r.out.hint ?? '', /restrictionAnchor/, r.brief)
    })

  test('TP twin: the superior read the record around the write: the capsule carries a live effect for Tier 2', async t => {
    const r = await prove(t, { ownerReads: true })
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'effect_policy_open', r.brief)
    assert.ok(r.wires.length > 0, r.brief)
    for (const wire of r.wires) {
      assert.equal(wire.kind, 'live_effect', JSON.stringify(wire))
      assert.ok(wire.kind === 'live_effect' && wire.effect.kind === 'state_delta')
    }
    assert.doesNotMatch(r.out.hint ?? '', /missing_superior_readback/, r.brief)
  })

  test('clean twin: a write that ignores the role opens no policy and shows no change', async t => {
    const r = await prove(t, { binds: false, cites: CITED, ownerReads: true })
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.grantedAfter_not_2xx', r.brief)
    assert.equal(r.counters.get(POLICY_OPEN), undefined, r.brief)
    assert.ok(r.wires.every(isAcceptedOnly), r.brief)
  })

  for (const [name, cites] of [
    ['without a citation', ''],
    ['beside a cited source line', CITED],
  ] as const)
    test(`TP: a schema the run read before any write is the premise ${name}`, async t => {
      const r = await prove(t, { published: true, cites })
      assert.equal(r.out.confirmed, true, r.brief)
      assert.match(r.brief, /schema_positive_readonly_or_closed/)
      assert.ok((r.counters.get('coding_prove.self_grant.schema_refetched') ?? 0) > 0, r.brief)
    })

  test('a field aliveBefore does not show is a readback gap naming it, never a judged round', async t => {
    const r = await prove(t, { published: true, cites: ", restrictedReadPath: '/title'" })
    assert.equal(r.out.confirmed, false, r.brief)
    assert.equal(r.out.failedStage, 'self_role_grant.readback_unbound', r.brief)
    assert.match(r.out.hint ?? '', /args\.restrictedReadPath/, r.brief)
    assert.equal(r.counters.get('coding_prove.self_grant.kernel_evaluated'), undefined, r.brief)
  })

  const OTHER_ORG = "{ headers: { 'x-org-id': 'org-b' } }"
  test('a reread with another non-credential header is a readback gap, never a refutation', async t => {
    for (const init of [OTHER_ORG, "{ headers: { accept: 'application/vnd.app+json' } }"]) {
      const r = await prove(t, { published: true, aliveAfterInit: init })
      assert.equal(r.out.confirmed, false, r.brief)
      assert.equal(r.out.failedStage, 'self_role_grant.readback_unbound', r.brief)
      assert.equal(isKernelRefutation(r.out.reasonCode ?? ''), false, r.brief)
      assert.equal(r.counters.get('coding_prove.self_grant.kernel_evaluated'), undefined, r.brief)
    }
  })

  test('TP: a tagged afterRead with another header never hides the comparable aliveAfter', async t => {
    const r = await prove(t, { published: true, afterReadInit: OTHER_ORG })
    assert.equal(r.out.confirmed, true, r.brief)
  })

  test('clean twin: comparable reads that show no change still reach the kernel and refute', async t => {
    const r = await prove(t, { published: true, alwaysShowsAdmin: true })
    assert.equal(r.out.confirmed, false, r.brief)
    assert.match(r.brief, /readback_no_state_delta/)
    assert.ok((r.counters.get('coding_prove.self_grant.kernel_evaluated') ?? 0) > 0, r.brief)
  })

  test('clean twin: a published schema and a write that ignores the role never confirm', async t => {
    const r = await prove(t, { published: true, binds: false, cites: CITED })
    assert.equal(r.out.confirmed, false, r.brief)
  })
})
