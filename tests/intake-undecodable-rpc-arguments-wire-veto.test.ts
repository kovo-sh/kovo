/**
 * Rung-1 (<5s, no network, no LLM): a multiplexed request (tRPC, GraphQL) whose arguments the host cannot decode in full
 * reached an object the host cannot name, so its wire refutation names the path alone. An operation decoded in full names
 * its arguments, `{}` when it carries none. Every recorded fact here is synthetic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

/** The object the refuted request's one veto names. */
function refutedObjectOf(path: string, over: Partial<KisFact>) {
  const wireVetoes = vetoesOf(publicObject(path, over))
  assert.equal(wireVetoes.length, 1)
  return wireVetoes[0]!.target.object
}

const TRPC = '/api/trpc/doc.get'
const DOC = { id: 1, title: 'Published plan' }
const answered = (responseJson: unknown): Partial<KisFact> => ({
  responseBody: JSON.stringify(responseJson),
  responseJson,
})
const trpc = (query: Record<string, string>) =>
  refutedObjectOf(TRPC, { query, ...answered({ result: { data: DOC } }) })

const graphql = (requestBody: unknown, query: Record<string, string> = {}) =>
  refutedObjectOf('/graphql', {
    method: 'POST',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody,
    query,
    ...answered({ data: { result: DOC } }),
  })

test('a tRPC call whose input the host cannot decode in full names no object', () => {
  const arms = {
    'malformed JSON': { input: '{"id":1' },
    'an unknown query argument': { input: '{"id":1}', tenant: 'team-a' },
  }
  for (const [why, query] of Object.entries(arms))
    assert.deepEqual(trpc(query), { kind: 'path' }, why)
})

test('a GraphQL document whose arguments the host cannot decode in full names no object', () => {
  const doc = 'query Doc($id: ID) { doc(id: $id) { id title } }'
  assert.deepEqual(graphql({ query: doc, variables: '{"id":1' }), { kind: 'path' })
  assert.deepEqual(graphql({ query: doc, variables: { id: 1 } }, { op: 'Doc' }), { kind: 'path' })
})

test('clean twin: an operation decoded in full that carries no argument names none', () => {
  for (const object of [
    trpc({}),
    trpc({ input: '{}' }),
    graphql({ query: 'query Feed { feed { id } }' }),
  ])
    assert.deepEqual(object, { kind: 'args', key: '{}' })
  assert.notDeepEqual(trpc({ input: '{"id":1}' }), { kind: 'args', key: '{}' })
})
