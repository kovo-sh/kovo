/**
 * Role-premise operation binding (`role-premise-coverage.ts`): the GraphQL placeholder binder and the per-transport
 * operation-key matcher.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  GRAPHQL_PLACEHOLDER_PATH,
  graphqlEndpointBinds,
  operationKeyMatchesProbe,
} from '../src/server/verify/inline/role-premise-coverage.ts'

const ORIGIN = 'https://app.example.test'
const HDRS = { 'content-type': 'application/json' }
const gqlBody = (op: string) =>
  JSON.stringify({ query: `mutation ${op} { ${op}(id: "n1") { id } }`, operationName: op })
const gqlProbe = (path: string, op: string) =>
  decodeProtocolRequest({ origin: ORIGIN, method: 'POST', path, headers: HDRS, body: gqlBody(op) })

test('GraphQL binder: the policy placeholder path binds any GraphQL endpoint; any other premise path binds exactly', () => {
  assert.equal(GRAPHQL_PLACEHOLDER_PATH, '/graphql')
  assert.equal(graphqlEndpointBinds('/graphql', '/api/graph'), true)
  assert.equal(graphqlEndpointBinds('/api/graph', '/api/graph'), true)
  assert.equal(graphqlEndpointBinds('/api/graph', '/graphql'), false)
  assert.equal(graphqlEndpointBinds('/admin-graph', '/api/graph'), false)
  for (const path of ['/graphql', '/api/graph']) {
    const probe = gqlProbe(path, 'renameNote')
    assert.equal(probe.transport, 'graphql', path)
    assert.equal(
      operationKeyMatchesProbe('POST /graphql#gql:mutation:renameNote', probe),
      true,
      path,
    )
    // Variant: a different operation id never binds, whatever the endpoint.
    assert.equal(
      operationKeyMatchesProbe('POST /graphql#gql:mutation:deleteNote', probe),
      false,
      path,
    )
  }
  // Variant: a concrete (non-placeholder) premise endpoint binds only that endpoint.
  assert.equal(
    operationKeyMatchesProbe(
      'POST /api/graph#gql:mutation:renameNote',
      gqlProbe('/api/graph', 'renameNote'),
    ),
    true,
  )
  assert.equal(
    operationKeyMatchesProbe(
      'POST /api/graph#gql:mutation:renameNote',
      gqlProbe('/graphql', 'renameNote'),
    ),
    false,
  )
})

test('R4: no endpoint alias pair is hardcoded (a concrete non-placeholder premise path never binds another endpoint)', () => {
  // The retired matcher aliased one app-specific GraphQL mount with the placeholder in BOTH directions.
  const onPlaceholder = gqlProbe('/graphql', 'renameNote')
  for (const mount of ['/metadata', '/api/graph', '/admin-graph']) {
    assert.equal(
      operationKeyMatchesProbe(`POST ${mount}#gql:mutation:renameNote`, onPlaceholder),
      false,
      mount,
    )
    assert.equal(
      operationKeyMatchesProbe(
        `POST ${mount}#gql:mutation:renameNote`,
        gqlProbe(mount, 'renameNote'),
      ),
      true,
      mount,
    )
    // Only the policy-minted placeholder path is endpoint-agnostic.
    assert.equal(
      operationKeyMatchesProbe(
        'POST /graphql#gql:mutation:renameNote',
        gqlProbe(mount, 'renameNote'),
      ),
      true,
      mount,
    )
  }
})
