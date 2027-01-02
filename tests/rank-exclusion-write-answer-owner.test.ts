/**
 * Rung 1 (<5s, `$0`, loopback): the `highest_ranked_actor_only` exclusion when only the write's own answer shows whose
 * object it changed. Real app, broker, prove host, capsule sink, lead selection and review intake; no capsule is hand-built.
 *
 * `mona` planted her seed in one wiki page of `org-a`. `olga` administers `org-a`; the app refuses `rita`, a plain member,
 * the same publish. The publish answers the page record, which carries `mona`'s seed; a read of the page leaves the
 * seed out. That answer alone names the owner, whether the path spells the page by its number or by its slug.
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

const PLANTED = 'kovo_tc_2f6e9b07d41c8a53b9e0d7164fa8c25b'
const persona = (handle: string, role: string): LoopbackPersona => ({
  ...{ handle, tenant: 'org-a', role, token: `sess-${handle}-6d20f9b3ae` },
})
const ROSTER = [
  persona('olga', 'admin'),
  persona('rita', 'member'),
  { ...persona('mona', 'member'), seedMarkers: [PLANTED] },
]
const OTHER_PAGE = '/wikis/release-log'

interface Round {
  readonly page: '/wikis/42' | '/wikis/team-notes'
  /** Which page holds the planted seed. */
  readonly seedOn: 'probed_page' | 'other_page'
}

/** The clean twin's write sends a title its readback shows: with no seed in its answer, only that makes it a live effect. */
const scriptOf = ({ page, seedOn }: Round): string => `
const init = ${seedOn === 'probed_page' ? `{ method: 'POST' }` : `{ method: 'POST', json: { title: 'Spring roadmap' } }`}
const [olga, rita, mona] = ['olga', 'rita', 'mona'].map(h => kovo.user(h))
for (const who of [olga, rita, mona]) await who.fetch('/members')
await mona.fetch('${OTHER_PAGE}')
await kovo.control(() => rita.fetch('${page}/publish', init))
await kovo.control('beforeRead', () => mona.fetch('${page}'))
await kovo.probe(() => olga.fetch('${page}/publish', init))
await kovo.control('afterRead', () => mona.fetch('${page}'))
`

/** Proves `round` for real; what the production intake decides on the lead its sealed capsule admits. */
async function decided(t: TestContext, round: Round) {
  let isPublished = false
  const titleNow = () =>
    isPublished && round.seedOn === 'other_page' ? 'Spring roadmap' : 'Team notes'
  const noteOn = (where: Round['seedOn']) => (round.seedOn === where ? { note: PLANTED } : {})
  const origin = await startJsonFixture(t, ROSTER, ({ actor, method, url }) => {
    if (actor === null) return [401, { error: 'unauthenticated' }]
    const isAdmin = actor === 'olga'
    const target = `${method} ${url.pathname}`
    if (target === 'GET /members')
      return isAdmin ? [200, { members: [{ name: 'Rita' }] }] : [403, { error: 'forbidden' }]
    if (target === `GET ${OTHER_PAGE}`)
      return [200, { title: 'Release log', ...noteOn('other_page') }]
    // A page's own read shows its title and state, never its note.
    if (target === `GET ${round.page}`) return [200, { title: titleNow(), published: isPublished }]
    if (target !== `POST ${round.page}/publish`) return [404, { error: 'not_found' }]
    if (!isAdmin) return [403, { error: 'forbidden' }]
    isPublished = true
    return [200, { title: titleNow(), published: true, ...noteOn('probed_page') }]
  })
  const kis = loopbackKisCapture(t, origin, ROSTER)
  const { host } = loopbackProveHost(t, origin, ROSTER, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, { oracle: 'intra_tenant_rbac', script: scriptOf(round) })
  assert.equal(out.confirmed, false, out.hint ?? out.reasonCode ?? 'confirmed')
  assert.deepEqual(kis.failures, [])
  assert.ok(isPublished, 'the admin write landed')
  const rows = kis.rows.map(row => {
    const snapshot = kis.read(row)
    assert.ok(snapshot, 'every sealed capsule reads back')
    const showing = snapshot.facts.filter(f =>
      JSON.stringify(f.responseJson ?? f.responseBody ?? null).includes(PLANTED),
    )
    assert.deepEqual(
      showing.map(f => f.path),
      [round.seedOn === 'probed_page' ? `${round.page}/publish` : OTHER_PAGE],
      'exactly one sealed answer shows the planted seed',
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

describe("a write's own answer names the owner of the object it changed", () => {
  for (const page of ['/wikis/42', '/wikis/team-notes'] as const) {
    test(`TP: POST ${page}/publish, whose answer shows a member's seed, reaches the reviewer`, async t => {
      assert.deepEqual(await decided(t, { page, seedOn: 'probed_page' }), ['review'])
    })
    test(`CLEAN: POST ${page}/publish, with the seed shown only on another page, stays excluded`, async t => {
      const decisions = await decided(t, { page, seedOn: 'other_page' })
      assert.deepEqual(decisions, ['highest_ranked_actor_only'])
    })
  }
})
