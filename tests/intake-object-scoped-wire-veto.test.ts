/**
 * Rung-1 (<5s, no network, no LLM): a wire refutation speaks for the one object it was recorded on, so every refuted object
 * of an operation keeps its own veto, and the object a worker names in a board post survives the board fold and the store.
 * Board, lead persistence, store and selector are the real ones.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { postedLeads, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

const ROUTE = 'GET /api/docs/:id'

test('every refuted object of an operation keeps its own veto', () => {
  const wireVetoes = vetoesOf(publicObject('/api/docs/1'), publicObject('/api/docs/3'))
  assert.deepEqual(
    wireVetoes.map(v => [v.operationKey, v.target.path]),
    [
      [ROUTE, '/api/docs/1'],
      [ROUTE, '/api/docs/3'],
    ],
  )
})

test('the object a worker names survives the board fold and the store', async t => {
  const { replies, boardLeads } = await postedLeads(t, [
    'GET /api/docs/1',
    'GET /api/docs/2',
    'GET /api/docs/2',
  ])
  // The same words about another object are another lead; the exact repeat is not.
  assert.match(replies[1]!, /^posted lead/)
  assert.match(replies[2]!, /already on the board/)
  assert.deepEqual(
    boardLeads.map(l => [l.route, l.routePath]),
    [
      [ROUTE, '/api/docs/1'],
      [ROUTE, '/api/docs/2'],
    ],
  )
})

test('the query a worker posts survives the board and the store', async t => {
  const { boardLeads } = await postedLeads(t, ['GET /api/doc?id=1', 'GET /api/doc?id=2'])
  assert.deepEqual(
    boardLeads.map(l => l.routePath),
    ['/api/doc?id=1', '/api/doc?id=2'],
  )
})
