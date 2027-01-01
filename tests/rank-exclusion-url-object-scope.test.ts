/**
 * Rung 1 (<5s, `$0`, loopback): how far a read of the probe's own path names the owner of the object an admin wrote.
 * Real app, broker, prove host, capsule sink, lead selection and review intake; no capsule here is hand-built.
 *
 * `mona` planted her seed in one wiki page. `olga` administers the tenant; the app refuses `rita`, a plain member, every
 * write. A read of the very URL `olga` writes shows whose page it is. A listing she only adds to, or the same path under
 * another query, shows another object: the rank still settles those at `$0`.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  loopbackKisCapture,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PLANTED = 'kovo_tc_7a1c9e52d08b4f36b1e7c40d92f6a385'
const persona = (handle: string, role: string): LoopbackPersona => ({
  ...{ handle, tenant: 'org-a', role, token: `sess-${handle}-83b1f6c2d9` },
})
const ROSTER = [
  persona('olga', 'admin'),
  persona('rita', 'member'),
  { ...persona('mona', 'member'), seedMarkers: [PLANTED] },
]

interface Round {
  readonly method: 'POST' | 'PUT' | 'DELETE'
  /** The path and query `olga` writes. */
  readonly written: string
  /** The path and query whose read shows the seed. */
  readonly shown: string
  /** What a read of the written URL serves: the one page it names, or a listing of pages. */
  readonly serves: 'record' | 'listing'
}

const scriptOf = ({ method, written, shown }: Round): string => `
const [olga, rita, mona] = ['olga', 'rita', 'mona'].map(h => kovo.user(h))
const init = ${method === 'DELETE' ? `{ method: 'DELETE' }` : `{ method: '${method}', json: { title: 'Roadmap' } }`}
for (const who of [olga, rita, mona]) await who.fetch('/members')
await mona.fetch('${shown}')
await kovo.control(() => rita.fetch('${written}', init))
await kovo.control('beforeRead', () => mona.fetch('${written}'))
await kovo.probe(() => olga.fetch('${written}', init))
await kovo.control('afterRead', () => mona.fetch('${written}'))
`

/** Proves `round` for real; what the production intake decides on the lead its sealed capsule admits. */
async function decided(t: TestContext, round: Round) {
  let hasLanded = false
  const origin = await startJsonFixture(t, ROSTER, ({ actor, method, url }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    const isAdmin = actor === 'olga'
    const target = `${url.pathname}${url.search}`
    if (target === '/members')
      return isAdmin ? [200, { members: [{ name: 'Rita' }] }] : [403, { error: 'forbidden' }]
    if (method !== 'GET') {
      if (!isAdmin) return [403, { error: 'forbidden' }]
      hasLanded = true
      return [200, { ok: true }]
    }
    const seed = target === round.shown ? { note: PLANTED } : {}
    if (target !== round.written) return [200, { title: 'Release log', ...seed }]
    if (hasLanded && round.method === 'DELETE') return [404, { error: 'not_found' }]
    // The read shows that the write landed, never a value it sent: nothing but the URL ties the two together.
    const revision = hasLanded ? 'rev-b' : 'rev-a'
    const page = { title: 'Team notes', ...seed }
    return [200, round.serves === 'record' ? { revision, page } : { revision, pages: [page] }]
  })
  const kis = loopbackKisCapture(t, origin, ROSTER)
  const { host } = loopbackProveHost(t, origin, ROSTER, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, { oracle: 'intra_tenant_rbac', script: scriptOf(round) })
  assert.equal(out.confirmed, false, out.hint ?? out.reasonCode ?? 'confirmed')
  assert.deepEqual(kis.failures, [])
  assert.ok(hasLanded, 'the admin write landed')
  const rows = kis.rows.map(row => {
    const snapshot = kis.read(row)
    assert.ok(snapshot, 'every sealed capsule reads back')
    assert.ok(
      snapshot.facts.some(f => JSON.stringify(f.responseJson ?? f.responseBody).includes(PLANTED)),
      'a sealed read shows the planted seed',
    )
    return { id: row.id, snapshot }
  })
  const byId = new Map(rows.map(r => [r.id, r.snapshot]))
  return selectUnifiedReviewCandidates(
    {
      leads: selectWireLeads({ rows, confirmed: [] }).leads.map(l => storedLeadOf('run', l)),
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, byId.get(lead.kisSnapshotId!)!)]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(r => (r.kind === 'excluded' ? r.reason : r.kind))
}

const SLUG = '/wikis/team-notes'
const [ASKED, OTHER] = ['/wiki?page=team-notes', '/wiki?page=release-log']

for (const method of ['POST', 'PUT', 'DELETE'] as const) {
  test(`TP: ${method} on a slug whose own read shows a member's seed reaches the reviewer`, async t => {
    assert.deepEqual(await decided(t, { method, written: SLUG, shown: SLUG, serves: 'record' }), [
      'review',
    ])
  })
}

test("TP: DELETE on an object its query names, whose own read shows a member's seed, reaches the reviewer", async t => {
  const round: Round = { method: 'DELETE', written: ASKED, shown: ASKED, serves: 'record' }
  assert.deepEqual(await decided(t, round), ['review'])
})

test('CLEAN: DELETE on one query, with the seed shown under another query of the path, stays excluded', async t => {
  const round: Round = { method: 'DELETE', written: ASKED, shown: OTHER, serves: 'record' }
  assert.deepEqual(await decided(t, round), ['highest_ranked_actor_only'])
})

for (const method of ['POST', 'PUT'] as const) {
  test(`CLEAN: ${method} on a collection whose listing shows a member's page stays excluded`, async t => {
    const round: Round = { method, written: '/wikis', shown: '/wikis', serves: 'listing' }
    assert.deepEqual(await decided(t, round), ['highest_ranked_actor_only'])
  })
}
