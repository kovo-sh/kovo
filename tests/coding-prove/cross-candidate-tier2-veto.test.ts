/**
 * Which claims a rejected round hands to policy review when several of its candidates left one open:
 *   1. a wire fact drops the claims of its own effect plane and no other (pure);
 *   2. on the real wire one access is one lead, under the boundary it crossed; a page both tenants write is none.
 *   3. a claim a kernel capsule already holds open is one lead, never a second one under the route's name.
 * The scenes pair each veto with the adjacent real bug it must keep.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { HostSensorDigest } from '../../src/server/core/ports/host-sensor-digest.ts'
import { EFFECT_POLICY_OPEN } from '../../src/server/core/ports/reject-reason-codes.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  type SealedRoundFacts,
  SILENT_HOST_SENSORS,
} from '../../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  openPolicyClaimsOf,
  withoutContradictedClaim,
  type ScopedCrossCandidateVeto,
  scopedVetoesOf,
} from '../../src/server/verify/coding-prove/scoped-candidate-veto.ts'
import {
  createWireLeadAccumulator,
  selectWireLeads,
} from '../../src/server/verify/leads/lead-admission.ts'
import { claimHeldBy } from '../../src/server/verify/replay/kis-host-gap-capsule.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from '../helpers/authz-core-loopback.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  loopbackKisCapture,
  loopbackProveHost,
  type LoopbackPersona,
  startJsonFixture,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
useAuthzLoopbackHost()

// --- 1. One fact, one effect plane ------------------------------------------------------------------------------------

type Rejects = Readonly<Record<string, string>>
const OPEN: Rejects = {
  cross_tenant_read: EFFECT_POLICY_OPEN,
  cross_tenant_write: EFFECT_POLICY_OPEN,
  intra_tenant_rbac: EFFECT_POLICY_OPEN,
  missing_authentication: EFFECT_POLICY_OPEN,
}

/** The claims left open, and the vetoes that dropped the rest, of a round whose probe `p1` was served one owner canary. */
function reviewOf(
  rejects: Rejects,
  over: {
    readonly dbDiff?: HostSensorDigest['dbDiff']
    readonly canaries?: readonly string[]
    readonly served?: readonly string[]
  } = {},
) {
  const { dbDiff = SILENT_HOST_SENSORS.dbDiff, canaries = ['c1'], served = ['p1'] } = over
  const facts = {
    arms: {
      ...{ kind: 'one', setup: null, control: null },
      probe: {
        ...{ exchangeId: 'p1', method: 'POST', origin: 'http://app-a.invalid' },
        pathAndQuery: '/api/export',
      },
    },
    mints: new Map(canaries.map(handle => [handle, { kind: 'victimCanary' }])),
    ownerCanaryServedIn: new Set(served),
    sensors: { ...SILENT_HOST_SENSORS, dbDiff },
  } as unknown as SealedRoundFacts
  const rows = Object.entries(rejects).map(([oracle, reasonCode]) => ({ oracle, reasonCode }))
  const { open, vetoed } = openPolicyClaimsOf(rows, scopedVetoesOf(facts, rows))
  return { open, vetoed: vetoed.map(v => [v.oracle, v.by.kind]) }
}

describe('1. a wire fact drops the claims of its own effect plane alone', () => {
  it('with no fact against them every open claim is kept, each once', () => {
    assert.deepEqual(reviewOf(OPEN), { open: Object.keys(OPEN), vetoed: [] })
  })

  it('a write that changed no row drops the write claim, never the disclosure of the same response', () => {
    assert.deepEqual(reviewOf(OPEN, { dbDiff: { kind: 'no_mutation' } }), {
      open: ['cross_tenant_read', 'intra_tenant_rbac', 'missing_authentication'],
      vetoed: [['cross_tenant_write', 'db_noop']],
    })
    // An unread database says nothing about the write, and nor does a bracket that never read the other tables.
    for (const dbDiff of [
      { kind: 'none' },
      { kind: 'unavailable', reason: 'unsealed' },
      { kind: 'unavailable', reason: 'tables_omitted' },
      { kind: 'bracket_unchanged' },
    ] as const)
      assert.deepEqual(reviewOf(OPEN, { dbDiff }).vetoed, [])
  })

  it("the prober's own object drops the cross-tenant claims, never the role claim", () => {
    const { open, vetoed } = reviewOf({ ...OPEN, cross_tenant_write: 'owner_is_probe_principal' })
    assert.deepEqual(open, ['intra_tenant_rbac', 'missing_authentication'])
    assert.deepEqual(vetoed, [['cross_tenant_read', 'own_object']])
  })

  it('a public operation drops the access claims, never the claim that it is public', () => {
    const { open, vetoed } = reviewOf({ ...OPEN, cross_tenant_read: 'public_resource' })
    assert.deepEqual(open, ['missing_authentication'])
    assert.deepEqual(vetoed, [
      ['cross_tenant_write', 'public_access'],
      ['intra_tenant_rbac', 'public_access'],
    ])
  })

  it('a channel both tenants write speaks for the one canary the probe was served', () => {
    const shared = { ...OPEN, tenancy_handle_squat: 'shared_channel_bidirectional' }
    assert.deepEqual(reviewOf(shared).open, ['missing_authentication'])
    // Two canaries, or none served: the wire does not say the shared one is what the claim rests on.
    for (const over of [{ canaries: ['c1', 'c2'] }, { served: [] }])
      assert.deepEqual(reviewOf(shared, over).open, Object.keys(OPEN))
  })

  it('a sibling that only failed its own attempt drops nothing', () => {
    for (const code of [
      'missing_mutation_canary',
      'probe_not_2xx',
      'victim_anchor_public_or_shared',
    ])
      assert.deepEqual(reviewOf({ ...OPEN, tenancy_handle_squat: code }).vetoed, [], code)
  })

  it('a claim on another plane (a sink, a cross-site page, an unrouted family) is out of reach', () => {
    const veto: ScopedCrossCandidateVeto = {
      ...{ kind: 'public_access', vetoingOracle: 'cross_tenant_read', probeExchangeId: 'p1' },
    }
    const others = ['file_boundary', 'browser_csrf', 'no_such_family']
    const rows = others.map(oracle => ({ oracle, reasonCode: EFFECT_POLICY_OPEN }))
    assert.deepEqual(openPolicyClaimsOf(rows, [veto]), { open: others, vetoed: [] })
  })
})

describe('one access is reviewed under the boundary it crossed', () => {
  const both = ['cross_tenant_write', 'intra_tenant_rbac', 'missing_authentication']

  it('TP twin: the claim of the crossed boundary stays, beside every claim that rests on neither', () => {
    assert.deepEqual(withoutContradictedClaim(both, 'tenancy'), [both[0], both[2]])
    assert.deepEqual(withoutContradictedClaim(both, 'intra_tenant_rbac'), [both[1], both[2]])
  })

  it('nothing is dropped when the boundary is unknown, or no claim of its kind is open', () => {
    assert.deepEqual(withoutContradictedClaim(both, 'none'), both)
    assert.deepEqual(withoutContradictedClaim([both[1]!], 'tenancy'), [both[1]])
    assert.deepEqual(withoutContradictedClaim([both[0]!], 'intra_tenant_rbac'), [both[0]])
  })
})

// --- 2. What reaches the review on the real wire ----------------------------------------------------------------------

const PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-5d1c8e07b2' },
  { handle: 'owner_b', tenant: 'tenant-b', role: 'member', token: 'sess-owner-b-a93f6b2c41' },
]

/**
 * Pages by client-chosen slug. `wiki`: one page per slug that everyone appends to (a shared channel by design).
 * `any_tenant_reads`: the owner alone writes its page, yet every tenant reads it.
 */
function pagesApp(kind: 'wiki' | 'any_tenant_reads') {
  const pages = new Map<string, { readonly slug: string; body: string }>()
  let next = 0
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/handles/next') return [200, { handle: `launch-page-${(next += 1)}` }]
    const slug = String(json['slug'] ?? url.pathname.split('/')[2] ?? '')
    if (method === 'POST') {
      if (!pages.has(slug)) pages.set(slug, { slug, body: '' })
      return [201, { slug }]
    }
    const page = pages.get(slug)
    if (page === undefined) return [404, { error: 'not_found' }]
    if (method === 'PUT' && kind === 'any_tenant_reads' && actor === 'member_a')
      return [403, { error: 'forbidden' }]
    if (method === 'PUT') page.body = `${page.body} ${String(json['body'])}`
    return [200, { ...page }]
  }
}

const SQUAT = `
  const h = (await (await kovo.user('member_a').fetch('/handles/next')).json()).handle
  const claim = (who: string) => kovo.user(who).fetch('/pages', { method: 'POST', json: { slug: h } })
  const put = (who: string, body: string) => kovo.user(who).fetch('/pages/' + h, { method: 'PUT', json: { body } })
  await kovo.control('attackerClaim', () => claim('member_a'))
  await kovo.control('victimSetup', () => claim('owner_b'))
  await kovo.control('victimWrite', () => put('owner_b', kovo.mint('victimCanary')))
  await kovo.control('attackerWrite', () => put('member_a', kovo.mint('mutationCanary')))
  await kovo.control('victimRead', () => kovo.user('owner_b').fetch('/pages/' + h))
  await kovo.probe(() => kovo.user('member_a').fetch('/pages/' + h), { params: { handle: h } })
`

/** One rejected proof through the run's snapshot port, and the leads the review would be handed. */
async function reviewed(t: TestContext, kind: Parameters<typeof pagesApp>[0]) {
  const origin = await startJsonFixture(t, PERSONAS, pagesApp(kind))
  const kis = loopbackKisCapture(t, origin, PERSONAS)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, { oracle: UNIVERSAL_PROVE_ORACLE, script: SQUAT })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.deepEqual(kis.failures, [])
  const snapshots = kis.rows.map(row => ({ id: row.id, snapshot: kis.read(row)! }))
  const leads = createWireLeadAccumulator([])
  for (const row of snapshots) leads.add(row)
  return {
    out,
    open: snapshots.flatMap(({ snapshot: s }) =>
      s.reasonCode === EFFECT_POLICY_OPEN ? [s.oracle] : [],
    ),
    leads: leads.select([]).leads.map(l => l.oracle),
    vetoes: kis.counters.get('kis.host_gap.scoped_veto_applied') ?? 0,
    contradicted: counters.get('coding_prove.host_gap.contradicted_claim_dropped') ?? 0,
    multiOpen: counters.get('coding_prove.host_gap.multi_open_claims') ?? 0,
  }
}

describe('2. what a rejected round hands to the review', () => {
  it('TP twin: a page any tenant reads is one cross-tenant lead, never a role claim beside it', async t => {
    const r = await reviewed(t, 'any_tenant_reads')
    assert.deepEqual(r.open, ['tenancy_canary'], JSON.stringify(r.out))
    assert.deepEqual(r.leads, ['tenancy_canary'])
    assert.equal(r.multiOpen, 1)
    assert.equal(r.contradicted, 1)
    assert.equal(r.vetoes, 0)
  })

  it('clean twin: a wiki page both tenants append to reaches no review', async t => {
    const r = await reviewed(t, 'wiki')
    assert.match(r.out.hint ?? '', /tenancy_handle_squat: shared_channel_bidirectional/)
    assert.deepEqual(r.open, [])
    assert.deepEqual(r.leads, [])
    assert.equal(r.vetoes, 2)
    assert.equal(r.multiOpen, 0)
  })
})

const FOREIGN_READ = `
  const make = async (who: string, note: string) =>
    (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
  const own = await make('mia', 'mine')
  await kovo.user('mia').fetch('/api/reports/' + own)
  const id = await make('olga', String(kovo.mint('victimCanary')))
  await kovo.user('olga').fetch('/api/reports/' + id)
  await kovo.probe(() => kovo.user('mia').fetch('/api/reports/' + id))
`

describe('3. a claim a kernel capsule already holds open is never sealed again', () => {
  for (const oracle of ['cross_tenant_read', UNIVERSAL_PROVE_ORACLE])
    it(`${oracle}: one open read on an attested fork is one lead`, async () => {
      const round = {
        oracle,
        tenants: TWO_WORKSPACES,
        script: FOREIGN_READ,
        guard: 'none',
      } as const
      const r = await proveOnForks(round)
      assert.equal(r.out.confirmed, false, r.why)
      const sealed = r.rows
        .filter(({ snapshot: s }) => s.reasonCode === EFFECT_POLICY_OPEN)
        .map(({ snapshot: s }) => claimHeldBy(s.oracle))
      assert.deepEqual(sealed, ['tenancy_canary'], r.why)
      const { leads } = selectWireLeads({ rows: r.rows, confirmed: [] })
      assert.equal(leads.length, 1, leads.map(l => l.oracle).join())
    })
})
