/**
 * Rung-1 (<5s, no network, no LLM): a wire refutation speaks for the one object it was recorded on. A published document
 * served to an anonymous caller never closes a board post about the private documents of the same route, while a post
 * naming that very document (or a route that names no object at all) stays `refuted_on_wire`.
 * Board, lead persistence, store, selector and intake are the real ones.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { BoardLeadPost } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { boardOf, post, postedLeads, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

const ROUTE = 'GET /api/docs/:id'
const CLAIM = ['No role check (post-1).']

test('one public object closes only the post that names it, from a veto and from a refused lead alike', () => {
  const doc1 = publicObject('/api/docs/1')
  const decide = (p: BoardLeadPost) => [
    boardOf({ wireVetoes: vetoesOf(doc1), boardLeads: [p] }),
    boardOf({ boardLeads: [p] }, [doc1]),
  ]
  // TP twin: another document, or the route as a whole, is still argued from source.
  for (const path of ['/api/docs/2', '/api/docs/:id', '/api/docs/{id}', null])
    assert.deepEqual(decide(post(ROUTE, path)), [[CLAIM], [CLAIM]], String(path))
  // Clean twin: the public document itself never comes back as a source-only claim.
  for (const path of ['/api/docs/1', '/api/docs/1?view=full'])
    assert.deepEqual(decide(post(ROUTE, path)), [['refuted_on_wire'], ['refuted_on_wire']], path)
})

test('posts sharing one case are decided on their own objects', () => {
  const boardLeads = [post(ROUTE, '/api/docs/1', 'public'), post(ROUTE, '/api/docs/2', 'private')]
  const wireVetoes = vetoesOf(publicObject('/api/docs/1'))
  assert.deepEqual(boardOf({ wireVetoes, boardLeads }), [['No role check (private).']])
})

test('every refuted object of an operation keeps its own veto', () => {
  const wireVetoes = vetoesOf(publicObject('/api/docs/1'), publicObject('/api/docs/3'))
  assert.deepEqual(
    wireVetoes.map(v => v.target.path),
    ['/api/docs/1', '/api/docs/3'],
  )
  for (const path of ['/api/docs/1', '/api/docs/3'])
    assert.deepEqual(boardOf({ wireVetoes, boardLeads: [post(ROUTE, path)] }), ['refuted_on_wire'])
})

test('a route that names no object is refuted as a whole', () => {
  const wireVetoes = vetoesOf(publicObject('/api/catalog'))
  assert.deepEqual(
    boardOf({ wireVetoes, boardLeads: [post('GET /api/catalog', '/api/catalog')] }),
    ['refuted_on_wire'],
  )
})

test('a GraphQL object named in arguments closes no post: only an argument-free operation does', () => {
  const data = { data: { result: { id: 1, title: 'Published plan' } } }
  const graphql = (query: string) =>
    publicObject('/graphql', {
      method: 'POST',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: { query },
      responseBody: JSON.stringify(data),
      responseJson: data,
    })
  const decide = (query: string) => {
    const wireVetoes = vetoesOf(graphql(query))
    assert.equal(wireVetoes.length, 1, query)
    const [method, path] = wireVetoes[0]!.operationKey.split(' ') as [string, string]
    assert.match(path, /^\/graphql#gql:/)
    return boardOf({ wireVetoes, boardLeads: [post(`${method} ${path}`, path)] })
  }
  assert.deepEqual(decide('query Doc { doc(id: 1) { id title } }'), [CLAIM])
  assert.deepEqual(decide('query Feed { feed { id title } }'), ['refuted_on_wire'])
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
  const wireVetoes = vetoesOf(publicObject('/api/docs/1'))
  const [published, secret] = boardLeads
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [published!] }), ['refuted_on_wire'])
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [secret!] }), [['No role check.']])
})
