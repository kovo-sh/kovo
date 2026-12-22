/**
 * @kernel P1 candidate 5 proof: `mutationMayHaveCommitted` reads GraphQL refusal from the builder's last-wins
 * `JSON.parse` fold of the response wire text. A `2xx` mutation body that repeats `data` (first a served mutation
 * root, then `data: null`) beside a typed denial error has two readings: a first-wins client saw the write land.
 * The ambiguous wire must stay in the intervening-mutation window (fail closed). Clean twin: the same body without
 * the shadowed served `data` is a clean refusal and leaves the window.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildEvidenceFactGraph,
  mayHaveLanded,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'

const MUTATION = 'mutation Upd { updateProject(id: "p_1", name: "renamed") { id name } }'
const ERRORS =
  '"errors":[{"message":"Forbidden","path":["updateProject"],"extensions":{"code":"FORBIDDEN"}}]'

const factOf = (responseBody: string) => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'mut',
        seq: 1,
        origin: 'http://127.0.0.1:4412',
        method: 'POST',
        status: 200,
        pathAndQuery: '/graphql',
        responseHeaders: { 'content-type': 'application/json' },
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b', 'content-type': 'application/json' },
        requestBody: JSON.stringify({ query: MUTATION }),
        responseBody,
      },
    ],
  })
  const mut = graph.exchangesById.get('mut')
  assert.ok(mut && !mut.isReadOperation && mut.transport === 'graphql')
  return { mut, inWindow: graph.interveningMutations.some(m => m.exchangeId === 'mut') }
}

test('@kernel FP bypass: repeated GraphQL `data` key with a served mutation root stays in the commit window', () => {
  const body = `{"data":{"updateProject":{"id":"p_1","name":"renamed"}},"data":null,${ERRORS}}`
  const { mut, inWindow } = factOf(body)
  assert.equal(mutationMayHaveCommitted(mut), true, 'first-wins reading shows the write committed')
  assert.equal(mayHaveLanded(mut), true)
  assert.equal(inWindow, true)
})

test('@kernel clean twin: single `data: null` beside a root typed denial leaves the commit window', () => {
  const { mut, inWindow } = factOf(`{"data":null,${ERRORS}}`)
  assert.ok(mut.hasTypedDenialError)
  assert.equal(mutationMayHaveCommitted(mut), false)
  assert.equal(inWindow, false)
})
