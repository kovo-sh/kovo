/**
 * @kernel BH37 operation-key-aliasing: a GraphQL operation whose only root selection is `__typename` never takes
 * a root-field operation key from its client-chosen operation name, so it cannot impersonate the real
 * root-field operation a `schema_role_annotation` premise guards.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const META_ONLY = 'query adminUsers { __typename }'
const REAL_FIELD = 'query adminUsers { adminUsers { id email } }'
const opIdOf = (query: string): string =>
  decodeProtocolRequest({ method: 'POST', path: '/graphql', headers: JSON_HDR, body: { query } })
    .opId

test('codec: a __typename-only operation takes the meta key, never its operation name', () => {
  assert.equal(opIdOf(REAL_FIELD), 'gql:query:adminUsers')
  assert.equal(opIdOf(META_ONLY), 'gql:query:__typename')
  assert.equal(opIdOf('mutation deleteOrg { __typename }'), 'gql:mutation:__typename')
  assert.equal(opIdOf('query { __typename adminUsers { id } }'), 'gql:query:adminUsers')
})
