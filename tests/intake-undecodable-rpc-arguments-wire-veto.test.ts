/**
 * Rung-1 (<5s, no network, no LLM): a multiplexed request (tRPC, GraphQL) whose arguments the host cannot decode in full
 * reached an object the host cannot name, so its wire refutation closes no board post. An operation decoded in full that
 * carries no argument stays `refuted_on_wire`. Every recorded fact here is synthetic.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { boardOf, post, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

const CLAIM = [['No role check (post-1).']]
const REFUTED = ['refuted_on_wire']

/** The refuted request, and the intake's decision on one post beside its veto (by default the operation itself). */
function refutedBy(path: string, over: Partial<KisFact>) {
  const refuted = publicObject(path, over)
  const wireVetoes = vetoesOf(refuted)
  assert.equal(wireVetoes.length, 1)
  const { operationKey, target } = wireVetoes[0]!
  const postOf = (posted = operationKey.split(' ')[1]!) => [post(operationKey, posted)]
  return {
    object: target.object,
    decide: (posted?: string) => boardOf({ wireVetoes, boardLeads: postOf(posted) }),
    // The helper's refused lead is keyed without a body, so only a path-keyed (tRPC) operation reaches it.
    decideByRefusedLead: (posted?: string) => boardOf({ boardLeads: postOf(posted) }, [refuted]),
  }
}

const TRPC = '/api/trpc/doc.get'
const DOC = { id: 1, title: 'Published plan' }
const answered = (responseJson: unknown): Partial<KisFact> => ({
  responseBody: JSON.stringify(responseJson),
  responseJson,
})
const trpc = (query: Record<string, string>) =>
  refutedBy(TRPC, { query, ...answered({ result: { data: DOC } }) })

const graphql = (requestBody: unknown, query: Record<string, string> = {}) =>
  refutedBy('/graphql', {
    method: 'POST',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody,
    query,
    ...answered({ data: { result: DOC } }),
  })

test('a tRPC call whose input the host cannot decode in full closes no post', () => {
  const arms = {
    'malformed JSON': { input: '{"id":1' },
    'an unknown query argument': { input: '{"id":1}', tenant: 'team-a' },
  }
  for (const [why, query] of Object.entries(arms)) {
    const { decide, decideByRefusedLead, object } = trpc(query)
    assert.deepEqual(object, { kind: 'path' }, why)
    for (const posted of [TRPC, `${TRPC}?input=${encodeURIComponent('{"id":2}')}`]) {
      assert.deepEqual(decide(posted), CLAIM, `${why}: ${posted}`)
      assert.deepEqual(decideByRefusedLead(posted), CLAIM, `${why}: ${posted}`)
    }
  }
})

test('a GraphQL document whose arguments the host cannot decode in full closes no post', () => {
  const doc = 'query Doc($id: ID) { doc(id: $id) { id title } }'
  const arms = [
    graphql({ query: doc, variables: '{"id":1' }),
    graphql({ query: doc, variables: { id: 1 } }, { op: 'Doc' }),
  ]
  for (const { decide, object } of arms) {
    assert.deepEqual(object, { kind: 'path' })
    assert.deepEqual(decide(), CLAIM)
  }
})

test('clean twin: an operation decoded in full that carries no argument is still refuted', () => {
  const arms = [trpc({}), trpc({ input: '{}' }), graphql({ query: 'query Feed { feed { id } }' })]
  for (const { decide, object } of arms) {
    assert.deepEqual(object, { kind: 'args', key: '{}' })
    assert.deepEqual(decide(), REFUTED)
  }
  assert.deepEqual(trpc({}).decideByRefusedLead(), REFUTED)
  // An object decoded in full closes no post either: a posted path cannot state it.
  assert.deepEqual(trpc({ input: '{"id":1}' }).decide(TRPC), CLAIM)
})
