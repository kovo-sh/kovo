// @kernel
/**
 * recall-153021feb8: a bypass that lists the notes before it opens one. The list showed the owner's value to an anonymous
 * caller, so it counted as public, though the bare list was denied and only the crossing value opened it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  as,
  control,
  JSON_TYPE,
  judge,
  note,
  NOTE,
  ownerRead,
  probe,
  seat,
  SEED,
  seed,
  UNPROVEN,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'

const LIST = '/fixture-a/notes'
const listed = `{"items":[${note(SEED)}]}`
const ADMIN = { 'x-admin': '1' }
const crossing = probe({ requestHeaders: ADMIN })
const listDenied = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'list_ctl', pathAndQuery: LIST, status: 401 },
  responseBody: '{"error":"authentication required"}',
  ...over,
})
const listCrossed = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'list_prb', pathAndQuery: LIST, requestHeaders: ADMIN, responseBody: listed },
  ...over,
})
const listOpen = (over: Over = {}): Hop => ({
  ...{ exchangeId: 'list_open', pathAndQuery: LIST, responseBody: listed },
  ...over,
})
const canaries = [{ value: SEED, persona: 'owner-a', mintExchangeId: 'seed' }]

describe('a list and then a detail through one bypass', () => {
  for (const [witness, scope] of [
    ['owner_read', {}],
    ['canary', { canaries }],
  ] as const) {
    const run = (...between: readonly Hop[]): string =>
      judge([seed(), ownerRead(), ...between, control(), crossing], scope)
    test(`TP (${witness}): the bare list was denied, the crossing opened it`, () => {
      assert.equal(run(listDenied(), listCrossed()), 'confirmed')
      assert.equal(run(listCrossed(), listDenied()), 'confirmed')
    })
    test(`FP (${witness}): the list is public, or nothing shows it is gated`, () => {
      assert.equal(run(listOpen()), UNPROVEN)
      assert.equal(run(listCrossed()), UNPROVEN)
      assert.equal(run(listDenied(), listCrossed(), listOpen()), UNPROVEN)
      const empty = listOpen({ pathAndQuery: `${LIST}?page=9`, responseBody: '{"items":[]}' })
      assert.equal(run(listDenied(), listCrossed(), empty), UNPROVEN, 'the bare route is served')
    })
    test(`FP (${witness}): the denial is no bare one of that very request`, () => {
      for (const denied of [
        listDenied({ pathAndQuery: '/fixture-a/reports' }),
        listDenied({ pathAndQuery: `${LIST}?scope=private` }),
        listDenied({ requestHeaders: { 'x-tenant': 'b' } }),
        listDenied(as('member-b')),
      ])
        assert.equal(run(denied, listCrossed()), UNPROVEN)
    })
    test(`FP (${witness}): the value came in another slot, with another value or beside another carrier`, () => {
      for (const crossed of [
        listCrossed({ requestHeaders: { 'x-page': '1' } }),
        listCrossed({ requestHeaders: { 'x-admin': '10' } }),
        listCrossed({ requestHeaders: {}, pathAndQuery: `${LIST}?x-admin=1` }),
        listCrossed({ requestHeaders: { ...ADMIN, 'x-tenant': 'b' } }),
      ])
        assert.equal(run(listDenied(), crossed), UNPROVEN)
    })
    test(`FP (${witness}): the list was opened to everyone between its denial and its crossing`, () => {
      const grant: Hop = {
        ...{ exchangeId: 'grant', method: 'PUT', pathAndQuery: '/fixture-a/settings' },
        ...{ requestBody: '{"open_to":"everyone"}', ...as('owner-a') },
      }
      assert.equal(run(listDenied(), grant, listCrossed()), UNPROVEN)
      assert.equal(run(grant, listDenied(), listCrossed()), 'confirmed')
    })
  }

  test('TP: a query and a body carrier, each in its own slot', () => {
    const query = { requestHeaders: {}, pathAndQuery: `${LIST}?debug=1` }
    const byQuery = probe({ requestHeaders: {}, pathAndQuery: `${NOTE}?debug=1` })
    assert.equal(
      judge([seed(), ownerRead(), listDenied(), listCrossed(query), control(), byQuery]),
      'confirmed',
    )
    const post = (path: string, body: string): Over => ({
      ...{ method: 'POST', pathAndQuery: path, requestHeaders: JSON_TYPE, requestBody: body },
    })
    const find = '/fixture-a/search/notes'
    const byBody = (crossed: string): string =>
      judge([
        seed(),
        ownerRead({ ...post(find, '{"id":17}'), ...as('owner-a') }),
        listDenied(post(LIST, '{"page":1}')),
        listCrossed(post(LIST, crossed)),
        control(post(find, '{"id":17}')),
        probe(post(find, '{"id":17,"debug":1}')),
      ])
    assert.equal(byBody('{"page":1,"debug":1}'), 'confirmed')
    assert.equal(byBody('{"page":1,"nested":{"debug":1}}'), UNPROVEN)
  })

  test('FP: a list denied on one lab fork gates nothing on another, where a grant may stand', () => {
    const run = (deniedOn: string, crossedOn: string): string =>
      judge([seed(), ownerRead(), listDenied(), listCrossed(), control(), crossing], {
        universes: new Map([
          ['list_ctl', { kind: 'fork', forkId: deniedOn }],
          ['list_prb', { kind: 'fork', forkId: crossedOn }],
        ]),
      })
    assert.equal(run('fork-1', 'fork-2'), UNPROVEN)
    assert.equal(run('fork-1', 'fork-1'), 'confirmed')
  })

  test('the denied list may lie in an earlier round; another origin’s denial gates nothing here', () => {
    const at = { seq: 5, sentOrder: 1, doneOrder: 5 }
    const run = (over: Over): string =>
      judge([seed(), ownerRead(), listCrossed(), control(), crossing], {
        priorRun: [{ ...seat(listDenied(), 0), ...at, ...over }],
      })
    // The owner's seed lies between that denial and the crossing, so it proves no single policy.
    assert.equal(run({}), UNPROVEN)
    assert.equal(run({ seq: 25, sentOrder: 26, doneOrder: 27 }), 'confirmed')
    const elsewhere = { origin: 'https://app-b.example.test' }
    assert.equal(run({ seq: 25, sentOrder: 26, doneOrder: 27, ...elsewhere }), UNPROVEN)
  })
})
