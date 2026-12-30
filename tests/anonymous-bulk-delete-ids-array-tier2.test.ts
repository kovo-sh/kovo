/**
 * Rung-1 ($0, 127.0.0.1 only): a delete sent with no credential that names its records by a plural id key (`{"ids":[7]}`,
 * `ids[]=7`) reaches the Tier 2 review like one that sends `{"id":7}`. Real `RequestBroker`, `CodingProveHost`, kernel and
 * KIS taps, then the production lead selector and review intake. SYNTHETIC app.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { anonymousWriteEffectOf } from '../src/server/verify/policy-corroboration/anonymous-write-effect.ts'
import {
  isIdListKey,
  leafKeyOf,
  referentOf,
  type LeafKeyKind,
} from '../src/server/verify/policy-corroboration/referent-names.ts'
import { sentIdTieOf } from '../src/server/verify/policy-corroboration/wire-prior-run.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { reviewedRound } from './helpers/service-event-round.ts'
import { startJsonFixture, type FixtureReply } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS = [
  { handle: 'alice', tenant: 'org-a', role: 'member', token: 'tok-alice-bulk-5d20' },
]

/** Alice reads item 7 on both sides of an anonymous bulk delete that sends `body`; `deletes`: the app honours it. */
async function bulkDelete(t: TestContext, body: object, deletes: boolean) {
  let present = true
  const origin = await startJsonFixture(t, PERSONAS, ({ actor, method, url }): FixtureReply => {
    if (method === 'POST') {
      if (deletes) present = false
      return deletes ? [200, { ok: true }] : [401, { error: 'sign in first' }]
    }
    if (actor === null) return [401, { error: 'sign in first' }]
    return url.pathname === '/api/items/7' && present
      ? [200, { id: 7, title: 'Plan' }]
      : [404, { error: 'not found' }]
  })
  const init = {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }
  const { snapshot, leads, reviews } = await reviewedRound(
    t,
    { origin, personas: PERSONAS },
    `
    const read = who => kovo.user(who).fetch('/api/items/7')
    await read('anonymous')
    await kovo.control('beforeRead', () => read('alice'))
    await kovo.probe(() => kovo.user('anonymous').fetch('/api/items/bulk-delete', ${JSON.stringify(init)}))
    await kovo.control('afterRead', () => read('alice'))`,
  )
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)!
  return {
    effect: anonymousWriteEffectOf(snapshot, probe)?.kind ?? null,
    leads: leads.length,
    reviews: reviews.length,
  }
}

describe('an anonymous bulk delete', () => {
  for (const body of [{ id: 7 }, { ids: [7] }, { ids: [6, 7] }, { _ids: [7] }, { itemIds: [7] }])
    test(`TP: ${JSON.stringify(body)} opens one review`, async t => {
      assert.deepEqual(await bulkDelete(t, body, true), { effect: 'deleted', leads: 1, reviews: 1 })
    })
  for (const body of [{ page: 7 }, { ids: [6, 8] }])
    test(`CLEAN: ${JSON.stringify(body)} names no record that is gone`, async t => {
      assert.deepEqual(await bulkDelete(t, body, true), { effect: null, leads: 0, reviews: 0 })
    })
  test('CLEAN: a server that refuses the request changed nothing', async t => {
    assert.deepEqual(await bulkDelete(t, { ids: [7] }, false), {
      ...{ effect: null, leads: 0, reviews: 0 },
    })
  })
})

describe('how sure it is that a sent id is of the record read', () => {
  const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
    ...{ exchangeId, seq, origin: 'http://app-a.test', method: 'GET', path: '/api/items/7' },
    ...{ status: 200, requestHeaders: {}, responseHeaders: {}, actorPersona: 'alice' },
    ...{ actorTenant: 'org-a', isAnonymous: false },
    ...over,
  })
  const tieOf = (path: string, type: string, requestBody: string) => {
    const read = fact('read', 1, {})
    const headers = { 'content-type': type }
    const probe = fact('p', 2, { method: 'POST', path, requestHeaders: headers, requestBody })
    return sentIdTieOf(exportSnapshotOf([read, probe], 'p'), read, probe)
  }
  const jsonTie = (body: object) =>
    tieOf('/api/items/bulk-delete', 'application/json', JSON.stringify(body))
  const formTie = (body: string) =>
    tieOf('/api/items/bulk-delete', 'application/x-www-form-urlencoded', body)

  test('plural and form-array keys tie like the singular ones', () => {
    assert.equal(jsonTie({ ids: [7] }), jsonTie({ id: 7 }))
    assert.equal(jsonTie({ itemIds: [7] }), 'stated')
    for (const key of ['ids', 'ids[]', 'item_ids[]'])
      assert.notEqual(formTie(`${encodeURIComponent(key)}=7`), 'none', key)
  })
  test('CLEAN: a page number, other ids, or a word that only ends like an id key', () => {
    for (const body of [{ page: 7 }, { ids: [6, 8] }, { bids: [7] }, { kids: 7 }])
      assert.equal(jsonTie(body), 'none', JSON.stringify(body))
  })
  test('on GraphQL a plural id names no kind, so it may be of any record', () => {
    const query = 'mutation D($team: Team!) { deleteItem(team: $team) { ok } }'
    const tie = (team: object) =>
      tieOf('/graphql', 'application/json', JSON.stringify({ query, variables: { team } }))
    assert.equal(tie({ ids: [7] }), 'stated')
    assert.equal(tie({ ids: [8] }), 'none')
  })
})

describe('leafKeyOf', () => {
  const bare = (enclosing: string | null): LeafKeyKind => ({ kind: 'bare_id', enclosing })
  const suffixed = (referent: string): LeafKeyKind => ({ kind: 'suffixed_id', referent })
  const plain = (name: string | null): LeafKeyKind => ({ kind: 'plain', name })
  for (const [path, key, referent] of [
    ['.id', bare(null), null],
    ['._id', bare(null), null],
    ['.ids', bare(null), null],
    ['._ids', bare(null), null],
    ['.ids[]', bare(null), null],
    ['.ids#0', bare(null), null],
    ['.project.id', bare('project'), 'project'],
    ['.line_items#3.id', bare('lineitems'), 'lineitems'],
    ['.deleteItem.ids', bare('deleteitem'), 'deleteitem'],
    ['.itemId', suffixed('item'), 'item'],
    ['.item_id', suffixed('item'), 'item'],
    ['.itemIds', suffixed('item'), 'item'],
    ['.item_ids[]', suffixed('item'), 'item'],
    ['.item-ids', suffixed('item'), 'item'],
    ['.itemIDs', suffixed('item'), 'item'],
    ['.data.projectId', suffixed('project'), 'project'],
    ...['grids', 'kids', 'bids', 'paid', 'valid', 'page'].map(
      word => [`.${word}`, plain(word), null] as const,
    ),
    ['.tags[]', plain('tags'), null],
    ['', plain(null), null],
  ] as const)
    test(`${path || '(root)'}: ${key.kind}`, () => {
      assert.deepEqual(leafKeyOf(path), key)
      assert.equal(referentOf(path), referent)
    })
})

test('isIdListKey: a plural id key or an array mark, never a word that only ends like one', () => {
  for (const path of [
    '.ids',
    '.tagIds#0',
    '.label_ids',
    '.a.item-ids#1',
    '.tag_id[]',
    '.tag_ids[]',
  ])
    assert.equal(isIdListKey(path), true, path)
  for (const path of [
    '.id',
    '.tagId',
    '.tagId#0',
    '.tags#0.id',
    '.grids#0',
    '.kids',
    '.tags[]',
    '',
  ])
    assert.equal(isIdListKey(path), false, path)
})
