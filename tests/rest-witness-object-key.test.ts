/**
 * Two REST rounds on one path that ask different things are two witnesses of its lead (rung 1, `<5s`, `$0`, unmocked). SYNTHETIC
 * capsules on a generic app, through the real selector. The arguments only tell witnesses apart: a replay differing by its
 * host mint is still one witness, and what refutes the path still refutes every round on it. Over real closes (real store,
 * scripted reviewer), a new witness reopens an acquittal and never buys a convicted lead a second review.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { alternateWitnessRefsOf } from '../src/lead.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  probedObjectOf,
  restWitnessArgsKeyOf,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ACQUITS, closeScan, stripped } from './helpers/close-scan.ts'
import { CONVICTS } from './helpers/post-loop-close.ts'
import { kx, LIST, ORIGIN, PERSONAS, ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

const MINTS = ['kovo-mut-51c78d20e4aa', 'kovo-mut-9be0347fd612'] as const
const OWNER_MINT = 'kovo-vic-77aa01c3d9e2'
const ADMITTED = 'effect_policy_open'
const REFUTED = 'public_operation_veto'

type Sent = Pick<KisFact, 'method' | 'path'> & Partial<KisFact>

const search = (query: Record<string, string>): Sent => ({
  ...{ method: 'GET', path: '/api/items', query },
})
const post = (body: unknown): Sent => ({
  ...{ method: 'POST', path: '/api/search' },
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: typeof body === 'string' ? body : JSON.stringify(body),
})

/** One rejected round of `bob`: what it sent, the rows it was served, its reject code and its own host mint. */
function round(
  sent: Sent,
  rows: readonly object[],
  reasonCode: string = ADMITTED,
  mint: string = MINTS[0],
): KernelInputSnapshotV1 {
  const probe: KisFact = {
    ...{ exchangeId: 'p', seq: 1, sentOrder: 10, doneOrder: 11, origin: 'http://app-a.test' },
    ...{ status: 200, requestHeaders: {}, responseHeaders: {}, isAnonymous: false },
    ...{ actorPersona: 'bob', actorTenant: 'org-b' },
    ...{ responseBody: JSON.stringify({ rows }), responseJson: { rows } },
    ...sent,
  }
  const s = exportSnapshotOf([probe], 'p')
  const owned = (value: string, ownerPersona: string, ownerTenant: string) => ({
    ...{ value, ownerPersona, ownerTenant, mintedInExchangeId: null, mintedSeq: null },
  })
  return {
    ...{ ...s, oracle: 'intra_tenant_rbac', reasonCode },
    canaries: [
      { ...owned(OWNER_MINT, 'ada', 'org-a'), purpose: 'victim_seed' },
      { ...owned(mint, 'bob', 'org-b'), purpose: 'attacker_mutation' },
    ],
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: 'rejected' },
  }
}

function select(...snapshots: readonly KernelInputSnapshotV1[]) {
  const { leads, drops, wireVetoes } = selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  })
  return {
    witnesses: leads.map(l => [
      l.kisSnapshotId,
      ...l.alternateWitnesses.map(w => (w.kind === 'sealed' ? w.kisSnapshotId : w.kind)),
    ]),
    drops: Object.fromEntries(drops),
    vetoes: wireVetoes.length,
  }
}

const probeOf = (s: KernelInputSnapshotV1): KisFact => s.facts[0]!
const keyOf = (s: KernelInputSnapshotV1): string | null => restWitnessArgsKeyOf(s, probeOf(s))
const MINE = [{ title: 'mine' }]
const THEIRS = [{ title: OWNER_MINT, owner: 'ada' }]
const KEPT_BOTH = { witnesses: [['kis-0', 'kis-1']], drops: {}, vetoes: 0 }
const FOLDED = { witnesses: [['kis-0']], drops: { duplicate_operation: 1 }, vetoes: 0 }

/** An echoed round, then a clean one on the same path with other arguments. */
const PAIRS: readonly (readonly [string, Sent, Sent])[] = [
  ['query', search({ q: 'mine' }), search({ owner: 'ada' })],
  ['JSON body', post({ q: 'mine' }), post({ q: 'theirs' })],
  ['JSON array body', post(['mine']), post(['theirs'])],
  ['64-bit id', post('{"id":9007199254740992}'), post('{"id":9007199254740993}')],
  [
    'repeated query name',
    {
      method: 'GET',
      path: '/api/items',
      queryPairs: [
        ['id', '1'],
        ['id', '9'],
      ],
    },
    {
      method: 'GET',
      path: '/api/items',
      queryPairs: [
        ['id', '2'],
        ['id', '9'],
      ],
    },
  ],
]

describe('REST witnesses of one path', () => {
  for (const [name, echoed, clean] of PAIRS) {
    test(`TP: a clean alternate round rides beside the echoed one (${name})`, () => {
      assert.deepEqual(select(round(echoed, MINE), round(clean, THEIRS)), KEPT_BOTH)
    })

    test(`CLEAN: a refutation of the path still vetoes both rounds (${name})`, () => {
      const rounds = [round(echoed, MINE), round(clean, THEIRS)]
      for (const s of rounds) assert.deepEqual(probedObjectOf(s, probeOf(s)), { kind: 'path' })
      // The refuting round asked something else again: it speaks for the path, not for its own arguments.
      const other: Sent = echoed.method === 'GET' ? search({ q: 'third' }) : post({ q: 'third' })
      for (const refuting of [other, echoed, clean]) {
        const { witnesses, drops, vetoes } = select(...rounds, round(refuting, MINE, REFUTED))
        assert.deepEqual(witnesses, [])
        assert.equal(drops['operation_kernel_refuted'], 2)
        assert.ok(vetoes > 0)
      }
    })
  }

  test('CLEAN: a replay that differs only by its host mint is one witness', () => {
    const asks: readonly ((mint: string) => Sent)[] = [
      mint => search({ q: `note ${mint}` }),
      mint => post({ q: mint, filter: { tags: ['a', mint] } }),
    ]
    for (const ask of asks) {
      const [first, second] = MINTS.map(mint => round(ask(mint), MINE, ADMITTED, mint))
      assert.notEqual(keyOf(first!), null)
      assert.equal(keyOf(first!), keyOf(second!))
      assert.deepEqual(select(first!, second!), FOLDED)
    }
  })

  test('CLEAN: the same arguments in another order are one witness', () => {
    const [a, b] = [post({ q: 'x', page: 1 }), post({ page: 1, q: 'x' })]
    assert.deepEqual(select(round(a, MINE), round(b, MINE)), FOLDED)
  })

  test('no key without arguments, for a body the host cannot read, or off REST', () => {
    const gql: Sent = { ...post({ query: '{ item(id: 1) { title } }' }), path: '/graphql' }
    const s = round(gql, MINE)
    assert.equal(probedObjectOf(s, probeOf(s)).kind, 'args')
    assert.equal(keyOf(s), null)
    assert.equal(keyOf(round(search({}), MINE)), null)
    assert.equal(keyOf(round(post('{"q":'), MINE)), null)
  })
})

/** One served rotation sent with `query`; `owned`: the owner's create is on record, so this round is argued before one without. */
function rotation(
  probeId: string,
  query: Record<string, string>,
  { owned = false, oracle }: { readonly owned?: boolean; readonly oracle?: string } = {},
): KernelInputSnapshotV1 {
  const base = stripped()
  const create = kx('own', 0, 'POST', '/api/orgs/org-a/things', 'owner_a', 201, { state: 'open' })
  return {
    ...base,
    oracle: oracle ?? base.oracle,
    facts: [
      ...(owned ? [{ ...base.facts[0]!, ...create }] : []),
      ...base.facts.map(f => ({
        ...f,
        ...(f.path === ROTATE ? { query } : {}),
        ...(f.exchangeId === base.claims.probe ? { exchangeId: probeId } : {}),
      })),
    ] as KernelInputSnapshotV1['facts'],
    claims: { ...base.claims, probe: probeId, ...(owned ? { anchor: 'own' } : {}) },
  }
}

const ROUTES = [
  { method: 'GET', pathTemplate: '/api/orgs/{orgId}/api-keys' },
  { method: 'POST', pathTemplate: '/api/orgs/{orgId}/api-keys/rotate' },
].map(route => ({ ...route, origin: ORIGIN, routeKey: `${route.method} ${route.pathTemplate}` }))

describe('a new REST witness of a lead an earlier close reviewed', () => {
  type Scan = Awaited<ReturnType<typeof closeScan>>
  const review = async (s: Scan, reply: typeof ACQUITS) => {
    const session = Object.assign(s.open(), { routes: ROUTES, personas: PERSONAS })
    return (await s.close(session, 'complete', async () => reply)).argued
  }
  const witnessCounts = (s: Scan) =>
    s.leads().map(l => 1 + (alternateWitnessRefsOf(l)?.length ?? Number.NaN))
  const convictions = (s: Scan) => s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId)

  for (const owned of [false, true]) {
    const rank = owned ? 'argued before the first' : 'argued after the first'

    test(`an acquitted lead is argued again (${rank})`, async t => {
      const s = await closeScan(t)
      s.seal(rotation('p-1', { q: 'mine' }))
      const [leadId] = await review(s, ACQUITS)
      assert.ok(leadId !== undefined)
      assert.deepEqual(await review(s, ACQUITS), [], 'the same evidence stays acquitted')
      s.seal(rotation('p-2', { q: 'theirs' }, { owned }))
      assert.deepEqual(await review(s, CONVICTS), [leadId])
      assert.deepEqual(witnessCounts(s), [2])
      assert.equal(convictions(s).length, 1)
    })

    test(`a convicted lead is not (${rank})`, async t => {
      const s = await closeScan(t)
      s.seal(rotation('p-1', { q: 'mine' }))
      assert.equal((await review(s, CONVICTS)).length, 1)
      const stored = convictions(s)
      for (const nth of [2, 3]) {
        s.seal(rotation(`p-${nth}`, { q: `theirs ${nth}` }, { owned }))
        assert.deepEqual(await review(s, CONVICTS), [])
        assert.deepEqual(witnessCounts(s), [nth])
      }
      assert.deepEqual(convictions(s), stored)
    })

    test(`CLEAN: a denial its reviewer never saw still reopens it (${rank})`, async t => {
      const s = await closeScan(t)
      s.seal(rotation('p-1', { q: 'mine' }))
      const argued = await review(s, CONVICTS)
      s.seal(rotation('p-2', { q: 'theirs' }, { owned }))
      const refused = { method: 'GET', path: LIST, response: '{"error":"forbidden"}' }
      s.record([
        { ...refused, who: 'member_a', status: 403 },
        { ...refused, who: 'owner_a', status: 200, response: '{"keys":[]}' },
      ])
      assert.deepEqual(await review(s, CONVICTS), argued)
      assert.deepEqual(await review(s, CONVICTS), [], 'and only once')
    })
  }

  test('TP: a new effect another lead claims too keeps its own review', async t => {
    const s = await closeScan(t)
    s.seal(rotation('p-1', { q: 'mine' }))
    assert.equal((await review(s, CONVICTS)).length, 1)
    s.seal(rotation('p-2', { q: 'theirs' }, { owned: true }))
    s.seal(rotation('p-2', { q: 'theirs' }, { owned: true, oracle: 'field_scope_rls' }))
    assert.equal((await review(s, CONVICTS)).length, 1)
    assert.deepEqual(await review(s, CONVICTS), [])
  })
})
