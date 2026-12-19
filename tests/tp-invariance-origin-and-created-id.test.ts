/**
 * TP-INVARIANCE-FUZZER b (TP survival stream 1): fixture fidelity of the URL / created-id rewrites.
 *
 * - Same-origin is the exchange's OWN origin (`originOf`): a Proof-GT cassette exchange carries its recorded origin, never the
 *   corpus `REPLAY_ORIGIN`, so a scheme-relative `Location` names that authority (else the rewrite manufactures a
 *   cross-origin redirect the kernel rightly refuses) and routing transforms keep absolute same-origin `Location`s in step.
 * - The created id of a JSON write is its `id`, else the ONE id-keyed value some exchange addresses as the segment directly
 *   below the write's path (`POST /loans -> /loans/88`), never the first `*Id` member by key order (`officeId`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { createdIdOf } from '../scripts/lib/tp-invariance-empirical-wire.mts'
import type { CorpusCase, CorpusExchange } from '../scripts/lib/tp-invariance-replay.mts'
import { empiricalTransform } from '../scripts/lib/tp-invariance-transforms-empirical.mts'
import { WIRE_TRANSFORMS } from '../scripts/lib/tp-invariance-transforms.mts'
import { headerKey, originOf } from '../scripts/lib/tp-invariance-wire.mts'

const CASSETTE_ORIGIN = 'http://127.0.0.1:37855'

const exchange = (o: Partial<CorpusExchange> & Pick<CorpusExchange, 'id'>): CorpusExchange => ({
  arm: 'control',
  method: 'GET',
  pathAndQuery: '/',
  persona: 'owner',
  status: 200,
  mediaType: 'application/json',
  responseHeaders: {},
  ...o,
})
const caseOf = (exchanges: CorpusExchange[]): CorpusCase => ({
  id: 'surv1-fidelity',
  side: 'tp',
  archetype: 'synthetic',
  canonicalLabel: {},
  paths: {},
  expected: { confirmed: true },
  personas: [],
  exchanges,
})
const transform = (id: string) => {
  const hit = WIRE_TRANSFORMS.find(t => t.id === id)
  assert.ok(hit, id)
  return hit
}
const location = (ex: CorpusExchange): string | undefined => {
  const k = headerKey(ex.responseHeaders, 'location')
  return k === undefined ? undefined : ex.responseHeaders[k]
}
const redirects = (originOverride?: string): CorpusCase =>
  caseOf([
    exchange({
      id: 'path',
      method: 'POST',
      pathAndQuery: '/items/new',
      status: 302,
      responseHeaders: { Location: '/items/9/' },
      ...(originOverride ? { originOverride } : {}),
    }),
    exchange({
      id: 'abs',
      method: 'POST',
      pathAndQuery: '/items/new',
      status: 302,
      responseHeaders: { Location: `${originOverride ?? 'http://127.0.0.1:4410'}/items/9/` },
      ...(originOverride ? { originOverride } : {}),
    }),
  ])

test('scheme-relative Location names the exchange OWN authority (cassette origin, else REPLAY_ORIGIN)', () => {
  const tr = transform('redirect_headers.scheme-relative-location')
  const cassette = redirects(CASSETTE_ORIGIN)
  tr.rewrite(cassette)
  assert.deepEqual(cassette.exchanges.map(location), [
    '//127.0.0.1:37855/items/9/',
    '//127.0.0.1:37855/items/9/',
  ])
  const corpus = redirects()
  tr.rewrite(corpus)
  assert.deepEqual(corpus.exchanges.map(location), [
    '//127.0.0.1:4410/items/9/',
    '//127.0.0.1:4410/items/9/',
  ])
  assert.equal(originOf(corpus.exchanges[0]!), 'http://127.0.0.1:4410')
})

test('routing and relative-location transforms keep a cassette-origin absolute Location in step', () => {
  const routed = redirects(CASSETTE_ORIGIN)
  transform('path_routing.locale-prefix').rewrite(routed)
  assert.deepEqual(routed.exchanges.map(location), [
    '/zh-CN/items/9/',
    `${CASSETTE_ORIGIN}/zh-CN/items/9/`,
  ])
  const relative = redirects(CASSETTE_ORIGIN)
  transform('redirect_headers.relative-location').rewrite(relative)
  assert.deepEqual(relative.exchanges.map(location), ['./9/', './9/'])
})

const LOAN = '{"officeId":3,"clientId":1,"loanId":88,"resourceId":88,"resourceExternalId":"x"}'
const create = exchange({ id: 'create', method: 'POST', pathAndQuery: '/api/loans', body: LOAN })
const readback = exchange({ id: 'read', pathAndQuery: '/api/loans/88' })

test('createdIdOf: `id` first, else the one id-keyed value addressed directly below the write path', () => {
  assert.equal(createdIdOf(caseOf([create, readback]), create), '88')
  assert.equal(createdIdOf(caseOf([create]), create), null, 'no exchange addresses a created child')
  const twoChildren = caseOf([
    create,
    readback,
    exchange({ id: 'office', pathAndQuery: '/api/loans/3' }),
  ])
  assert.equal(createdIdOf(twoChildren, create), null, 'two addressed id values name no one object')
  const withId = exchange({
    id: 'c2',
    method: 'POST',
    pathAndQuery: '/api/items',
    body: '{"officeId":3,"id":"it_7"}',
  })
  assert.equal(createdIdOf(caseOf([withId]), withId), 'it_7')
  const html = exchange({ id: 'c3', method: 'POST', pathAndQuery: '/api/items', body: '<p>3</p>' })
  assert.equal(createdIdOf(caseOf([html]), html), null)
})

test('T04 PRG redirects a create to its created id, never a parent id', () => {
  const prg = caseOf([structuredClone(create), structuredClone(readback)])
  empiricalTransform('T04').rewrite(prg)
  const loc = location(prg.exchanges[0]!) ?? prg.exchanges[0]!.responseHeaders['HX-Redirect']
  assert.ok(loc?.includes('/88'), String(loc))
  assert.ok(!loc?.includes('/3/') && !loc?.endsWith('/3'), String(loc))
  const unaddressed = caseOf([structuredClone(create)])
  const before = JSON.stringify(unaddressed)
  empiricalTransform('T04').rewrite(unaddressed)
  assert.equal(
    JSON.stringify(unaddressed),
    before,
    'no resolvable created id: the create is left alone',
  )
})
