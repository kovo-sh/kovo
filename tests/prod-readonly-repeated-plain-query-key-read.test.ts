// @fixes recall-6b02afa2d5 infra-48e9c2218b
/**
 * recall-6b02afa2d5 guard suite (< 1s): a REST search route repeating a plain `?query=` term
 * (`GET /search?query=red&query=blue`) is a read. Since fd5ece5ec6 every egress gate adopts the whole-request state
 * effect, and the repeated-`?query=` rule (3e0f29238c) folded ANY repeat to `unknown`, so a plain read was
 * refused (the lease named it `graphql_mutation`). A repeat is `unknown` only when a copy carries
 * the `{` every GraphQL selection set opens with (P0 a0ad8d0553: copies may join into one document). Clean twins: one mutation copy, two read documents
 * (first-wins and last-wins servers run different documents) and an over-budget copy all stay refused.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { evaluateLeaseCarrierEligibility } from '../src/server/approval-lease-carriers.ts'
import { classifyRequestStateEffect } from '../src/server/protocol/request-state-effect.ts'

const ORIGIN = 'https://app-a.example'
const enc = encodeURIComponent
const OVER_BUDGET = `${'{a'.repeat(40)}${'}'.repeat(40)}`

function gates(pathAndQuery: string) {
  const effect = classifyRequestStateEffect({
    method: 'GET',
    pathAndQuery,
    headers: null,
    body: { kind: 'text', text: '' },
  })
  const lease = evaluateLeaseCarrierEligibility({
    scope: 'any',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery,
  })
  return { effect, lease }
}

describe('recall-6b02afa2d5: repeated plain ?query= search term is a read', () => {
  for (const path of ['/search?query=red&query=blue', '/api/search?query=red&query=red&page=2']) {
    test(`TP: ${path} is admitted as a read`, () => {
      const { effect, lease } = gates(path)
      assert.equal(effect, 'read')
      assert.deepEqual(lease, { eligible: true })
    })
  }

  const twins: ReadonlyArray<readonly [string, string]> = [
    [
      'one mutation copy',
      `/search?query=red&query=${enc('mutation { deleteNote(id: "n1") { id } }')}`,
    ],
    ['mutation copy first', `/search?query=${enc('mutation{del}')}&query=blue`],
    ['two read documents', `/graphql?query=${enc('{viewer}')}&query=${enc('{admin{id}}')}`],
    ['an over-budget copy', `/search?query=red&query=${enc(OVER_BUDGET)}`],
  ]
  for (const [name, path] of twins) {
    test(`clean twin: ${name} stays refused`, () => {
      const { effect, lease } = gates(path)
      assert.equal(effect, 'unknown')
      assert.equal(lease.eligible, false)
    })
  }

  test('clean twin: a mutation copy is lease-ineligible as graphql_mutation', () => {
    const { lease } = gates(`/search?query=red&query=${enc('mutation{del}')}`)
    assert.equal(lease.eligible, false)
    if (!lease.eligible) assert.equal(lease.code, 'graphql_mutation')
  })
})
