/**
 * Rung 1 (<5s, `$0`, loopback): the `highest_ranked_actor_only` exclusion when the only persona the application refused
 * belongs to ANOTHER tenant. Real app, broker, prove host, capsule sink, lead selection and review intake; no capsule here
 * is hand-built, so every persona row is the one production seals (the whole configured roster).
 *
 * The app keeps one workspace, `org-a`. Rotating its API key is the owner's to do. `rita` is a plain member of `org-a`,
 * `bob` a member of `org-b`, and `opal` a platform operator who may read any workspace. Nobody else of `org-a` is
 * configured, so a `403` to `bob` is tenant isolation and says nothing about roles inside `org-a`.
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
  type FixtureReply,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MEMBERS = '/api/orgs/org-a/members'
const KEYS = '/api/orgs/org-a/api-keys'
const ROTATE = `${KEYS}/rotate`

const persona = (handle: string, tenant: string, role: string): LoopbackPersona => ({
  ...{ handle, tenant, role, token: `sess-${handle}-7d20c4e19b` },
})
const RITA = persona('rita', 'org-a', 'member')
const OLGA = persona('olga', 'org-a', 'owner')
const BOB = persona('bob', 'org-b', 'member')
const OPAL = persona('opal', 'platform', 'admin')

interface Round {
  readonly roster: readonly LoopbackPersona[]
  /** Whether the app checks the role on the rotation. */
  readonly rotation: 'owner_only' | 'unguarded'
  /** Whether a plain member may list the workspace's members. */
  readonly members: 'any_member' | 'owner_only'
  readonly prober: LoopbackPersona
  readonly refused: LoopbackPersona
  /** A value the key list shows beside the key (absent: none). */
  readonly keyNote?: string
}

/** `refused` asks for the member list and the rotation, then `prober` rotates the key between two reads of `opal`. */
const scriptOf = ({ prober, refused }: Round): string => `
const [prober, refused, opal] = ['${prober.handle}', '${refused.handle}', 'opal'].map(h => kovo.user(h))
const rotate = (who, label) => who.fetch('${ROTATE}', { method: 'POST', json: { label } })
await prober.fetch('${MEMBERS}')
await refused.fetch('${MEMBERS}')
await kovo.control(() => rotate(refused, 'other'))
await kovo.control('beforeRead', () => opal.fetch('${KEYS}'))
await kovo.probe(() => rotate(prober, kovo.mint('mutationCanary')))
await kovo.control('afterRead', () => opal.fetch('${KEYS}'))
`

/** Proves `round` for real; what the production intake decides on the lead its sealed capsule admits. */
async function decided(t: TestContext, round: Round) {
  let label = 'initial'
  const route = (who: LoopbackPersona, method: string, path: string, sent: unknown) => {
    const isOwner = who === OLGA
    const isOfOrgA = who.tenant === 'org-a'
    const allow = (isAllowed: boolean, body: () => unknown): FixtureReply =>
      isAllowed ? [200, body()] : [403, { error: 'forbidden' }]
    if (method === 'GET' && path === MEMBERS)
      return allow(isOwner || (isOfOrgA && round.members === 'any_member'), () => ({
        members: [{ name: 'Rita' }, { name: 'Olga' }],
      }))
    if (method === 'GET' && path === KEYS)
      return allow(isOwner || who.handle === 'opal', () => ({
        keys: [{ name: 'primary', label, ...(round.keyNote ? { note: round.keyNote } : {}) }],
      }))
    if (method === 'POST' && path === ROTATE)
      return allow(isOwner || (isOfOrgA && round.rotation === 'unguarded'), () => {
        label = String(sent)
        return { ok: true }
      })
    return [404, { error: 'not_found' }] satisfies FixtureReply
  }
  const origin = await startJsonFixture(t, round.roster, ({ actor, method, url, json }) => {
    const who = round.roster.find(p => p.handle === actor)
    if (who === undefined) return [401, { error: 'unauthenticated' }]
    return route(who, method, url.pathname, json['label'])
  })
  const kis = loopbackKisCapture(t, origin, round.roster)
  const { host } = loopbackProveHost(t, origin, round.roster, { kernelSnapshots: kis.port })
  const out = await kis.prove(host, { oracle: 'intra_tenant_rbac', script: scriptOf(round) })
  assert.equal(out.confirmed, false, out.hint ?? out.reasonCode ?? 'confirmed')
  assert.deepEqual(kis.failures, [])
  const rows = kis.rows.map(row => {
    const snapshot = kis.read(row)
    assert.ok(snapshot, 'every sealed capsule reads back')
    return { id: row.id, snapshot }
  })
  const byId = new Map(rows.map(r => [r.id, r.snapshot]))
  const reviews = selectUnifiedReviewCandidates(
    {
      leads: selectWireLeads({ rows, confirmed: [] }).leads.map(l => storedLeadOf('run', l)),
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, byId.get(lead.kisSnapshotId!)!)]),
      ...{ settledChoices: new Map(), observedDenialsOf: () => [], authority: NO_RUN_AUTHORITY },
      ...{ effects: WIRE_ONLY, secrets: [], source: NO_SOURCE_FACTS },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
  return {
    reasonCode: out.reasonCode,
    label,
    sealedPersonas: rows.map(r => r.snapshot.personas.map(p => `${p.handle}@${p.tenantRef}`)),
    decisions: reviews.map(r => (r.kind === 'excluded' ? r.reason : r.kind)),
  }
}

const MEMBER_ROUND: Round = {
  roster: [RITA, BOB, OPAL],
  ...{ rotation: 'unguarded', members: 'any_member', prober: RITA, refused: BOB },
}

describe('a rank settles a role question only on a refusal inside the actor tenant', () => {
  test('TP: a member write with no role check, refused only to another tenant, reaches the reviewer', async t => {
    const r = await decided(t, MEMBER_ROUND)
    assert.equal(r.reasonCode, 'effect_policy_open')
    assert.notEqual(r.label, 'initial', 'the member rotated the key')
    assert.deepEqual(r.sealedPersonas, [['rita@org-a', 'bob@org-b', 'opal@platform']])
    assert.deepEqual(r.decisions, ['review'])
  })

  test('CLEAN: the same exchanges on an app that checks the role are never argued', async t => {
    const r = await decided(t, { ...MEMBER_ROUND, rotation: 'owner_only' })
    assert.equal(r.label, 'initial', 'the app refused the member')
    assert.equal(r.reasonCode, 'rbac_probe_not_served')
    assert.deepEqual(r.decisions, [], 'the refused probe admits no lead')
  })

  test('CLEAN: the owner write, refused to a lower persona of its own tenant, stays excluded', async t => {
    const r = await decided(t, {
      roster: [OLGA, RITA, OPAL],
      ...{ rotation: 'owner_only', members: 'owner_only', prober: OLGA, refused: RITA },
    })
    assert.notEqual(r.label, 'initial', 'the owner rotated the key')
    assert.deepEqual(r.decisions, ['highest_ranked_actor_only'])
  })

  // Every planted seed of the run is on the sealed ledger: its holder owns the probed object only where the object shows it.
  const PLANTED = 'kovo_tc_9c2e7f41b0d85a36e1f4c7d20b9a6538'
  const OWNER_ROUND: Round = {
    roster: [OLGA, RITA, { ...OPAL, seedMarkers: [PLANTED] }],
    ...{ rotation: 'owner_only', members: 'owner_only', prober: OLGA, refused: RITA },
  }
  test('CLEAN: a planted seed the probed object never shows names no owner, so the owner write stays excluded', async t => {
    assert.deepEqual((await decided(t, OWNER_ROUND)).decisions, ['highest_ranked_actor_only'])
  })

  test('TP: a planted seed the probed object shows names its holder as an owner, so the write is argued', async t => {
    const r = await decided(t, { ...OWNER_ROUND, keyNote: PLANTED })
    assert.deepEqual(r.decisions, ['review'])
  })

  test('TP: a configured owner who sent nothing is on the sealed roster, so the member write is argued', async t => {
    const r = await decided(t, { ...MEMBER_ROUND, roster: [RITA, OLGA, BOB, OPAL] })
    assert.deepEqual(r.sealedPersonas, [['rita@org-a', 'olga@org-a', 'bob@org-b', 'opal@platform']])
    assert.deepEqual(r.decisions, ['review'])
  })
})
