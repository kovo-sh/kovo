/**
 * Rung 1 (<5s, `$0`, loopback): the `highest_ranked_actor_only` exclusion when the probed object is addressed by a slug.
 * Real app, broker, prove host, capsule sink, lead selection and review intake; no capsule here is hand-built.
 *
 * `mona` planted her seed in one wiki page of `org-a`. `olga` administers `org-a` and `rita` is another plain member, whom
 * the app refuses the write. The page's own read shows `mona`'s seed, so `olga` writes another persona's object: a rank
 * never settles that, whether the path names the page by its number or by its slug.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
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

const PLANTED = 'kovo_tc_4b8d1e60c7f2935ad0e6b1f8427c9a35'
const persona = (handle: string, role: string): LoopbackPersona => ({
  ...{ handle, tenant: 'org-a', role, token: `sess-${handle}-51c8e0d7f2` },
})
const OLGA = persona('olga', 'admin')
const RITA = persona('rita', 'member')
const MONA: LoopbackPersona = { ...persona('mona', 'member'), seedMarkers: [PLANTED] }
const ROSTER = [OLGA, RITA, MONA]

const MEMBERS = '/members'
const OTHER_PAGE = '/wikis/release-log'

interface Round {
  /** How the path names the page; its record states the number 42 either way. */
  readonly page: '/wikis/42' | '/wikis/team-notes'
  readonly write: 'DELETE' | 'PATCH'
  /** Which page holds the planted seed. */
  readonly seedOn: 'probed_page' | 'other_page'
}

const scriptOf = ({ page, write }: Round): string => `
const [olga, rita, mona] = ['olga', 'rita', 'mona'].map(h => kovo.user(h))
const init = ${write === 'DELETE' ? `{ method: 'DELETE' }` : `{ method: 'PATCH', json: { archived: true } }`}
for (const who of [olga, rita, mona]) await who.fetch('${MEMBERS}')
await mona.fetch('${OTHER_PAGE}')
await kovo.control(() => rita.fetch('${page}', init))
await kovo.control('beforeRead', () => mona.fetch('${page}'))
await kovo.probe(() => olga.fetch('${page}', init))
await kovo.control('afterRead', () => mona.fetch('${page}'))
`

/** Proves `round` for real; what the production intake decides on the lead its sealed capsule admits. */
async function decided(t: TestContext, round: Round) {
  const page = { id: 42, title: 'Team notes', archived: false }
  let isDeleted = false
  const noteOn = (where: Round['seedOn']) => (round.seedOn === where ? { note: PLANTED } : {})
  const origin = await startJsonFixture(t, ROSTER, ({ actor, method, url }) => {
    if (!ROSTER.some(p => p.handle === actor)) return [401, { error: 'unauthenticated' }]
    const isAdmin = actor === 'olga'
    if (method === 'GET' && url.pathname === MEMBERS)
      return isAdmin ? [200, { members: [{ name: 'Rita' }] }] : [403, { error: 'forbidden' }]
    if (method === 'GET' && url.pathname === OTHER_PAGE)
      return [200, { id: 77, title: 'Release log', ...noteOn('other_page') }]
    if (url.pathname !== round.page || isDeleted) return [404, { error: 'not_found' }]
    if (method === 'GET') return [200, { ...page, ...noteOn('probed_page') }]
    if (!isAdmin) return [403, { error: 'forbidden' }]
    if (method === 'DELETE') isDeleted = true
    else page.archived = true
    return [200, { ok: true }]
  })
  const kis = loopbackKisCapture(t, origin, ROSTER)
  const { host } = loopbackProveHost(t, origin, ROSTER, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, { oracle: 'intra_tenant_rbac', script: scriptOf(round) })
  assert.equal(out.confirmed, false, out.hint ?? out.reasonCode ?? 'confirmed')
  assert.deepEqual(kis.failures, [])
  assert.ok(isDeleted || page.archived, 'the admin write landed')
  const rows = kis.rows.map(row => {
    const snapshot = kis.read(row)
    assert.ok(snapshot, 'every sealed capsule reads back')
    assert.ok(
      snapshot.canaries.some(c => c.value === PLANTED && c.ownerPersona === 'mona'),
      'the planted seed is on the sealed ledger',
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

describe('a planted seed on the probed object names its owner however the path spells the object', () => {
  for (const write of ['DELETE', 'PATCH'] as const) {
    for (const page of ['/wikis/42', '/wikis/team-notes'] as const) {
      test(`TP: ${write} ${page}, whose own read shows a member's seed, reaches the reviewer`, async t => {
        assert.deepEqual(await decided(t, { page, write, seedOn: 'probed_page' }), ['review'])
      })
      test(`CLEAN: ${write} ${page}, with the seed shown only on another page, stays excluded`, async t => {
        const decisions = await decided(t, { page, write, seedOn: 'other_page' })
        assert.deepEqual(decisions, ['highest_ranked_actor_only'])
      })
    }
  }
})
