/**
 * A GraphQL body that repeats a JSON key has two readings (first-wins, last-wins), so no argument of it is credited as the
 * one that changed. Hermetic, no internal mock.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { changedParamsOf } from '../src/server/protocol/sent-params.ts'

const QUERY = 'query Q($id: ID, $q: String) { item(id: $id, q: $q) { id } }'
const of = (body: string) => ({
  request: {
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': 'application/json' },
    body,
  },
  custody: { kind: 'unattested' } as const,
})
const changed = (probe: string, control: string) =>
  changedParamsOf(of(probe), of(control))?.map(p => `${p.plane}:${p.name}`) ?? null

const withVariables = (variables: string) =>
  `{"query":${JSON.stringify(QUERY)},"variables":${variables}}`
const CONTROL = withVariables('{"id":"1","q":"a"}')
const PROBE = withVariables('{"id":"2","q":"a"}')

describe('the changed arguments of a body that repeats a JSON key', () => {
  const repeated = {
    'a variable': withVariables('{"id":"1","id":"2","q":"a"}'),
    'the variables member': `{"query":${JSON.stringify(QUERY)},"variables":{"id":"1"},"variables":{"id":"2"}}`,
  }
  for (const [where, body] of Object.entries(repeated))
    it(`cannot be compared when ${where} is repeated in the probe, the control or both`, () => {
      assert.equal(changed(body, CONTROL), null)
      assert.equal(changed(PROBE, body), null)
      assert.equal(changed(body, body), null)
    })

  it('are still named when each key is sent once', () => {
    assert.deepEqual(changed(PROBE, CONTROL), ['graphql_arg:id'])
    assert.deepEqual(changed(withVariables('{"id":"2","q":"b"}'), CONTROL), [
      'graphql_arg:id',
      'graphql_arg:q',
    ])
    assert.deepEqual(changed(CONTROL, CONTROL), [])
  })
})
