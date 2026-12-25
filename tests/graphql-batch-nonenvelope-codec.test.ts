/**
 * c60-0a57c490b7: a JSON batch carrying >= 1 real GraphQL member stays in the GraphQL codec, each non-envelope or
 * undecodable member a fail-closed truncated slot (never a REST `POST /graphql` body whose 200 error array reads `ok`).
 * A JSON array with no GraphQL member stays REST; a well-formed batch keeps its exact opIds and outcome.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  decodeGraphqlRequest,
  decodeGraphqlResponse,
} from '../src/server/protocol/codecs/graphql.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  type ProtocolRequestView,
} from '../src/server/protocol/operation-ir.ts'
import { codecRequestView } from './helpers/codec-request-view.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const MUTATION = { query: 'mutation { deleteUser(id: "u-2") { id } }' }
const QUERY = { query: 'query { me { id } }' }
const FORBIDDEN = { errors: [{ message: 'denied', extensions: { code: 'FORBIDDEN' } }] }

const view = (body: unknown): ProtocolRequestView =>
  codecRequestView({ method: 'POST', pathTemplate: '/graphql', headers: JSON_HDR, body })
const protoReq = (body: unknown) =>
  decodeProtocolRequest({ method: 'POST', path: '/graphql', headers: JSON_HDR, body })

test('mixed batch [mutation, {}] stays GraphQL with a fail-closed truncated slot', () => {
  const m = decodeGraphqlRequest(view([MUTATION, {}]))
  assert.ok(m)
  assert.equal(m.opId, 'gql:batch:[gql:mutation:deleteUser|gql:truncated]')
  assert.deepEqual(m.subOperations, ['gql:mutation:deleteUser', 'gql:truncated'])
  assert.equal(m.isBatch, true)
  assert.equal(m.isReadOperation, false)
  const d = protoReq([MUTATION, {}])
  assert.equal(d.transport, 'graphql')
  const r = decodeProtocolResponse(d, {
    status: 200,
    headers: JSON_HDR,
    json: [{ data: { deleteUser: null }, ...FORBIDDEN }, { errors: [{ message: 'bad' }] }],
  })
  assert.notEqual(r.outcome, 'ok')
})

test('mixed batch [{}, query] stays GraphQL, is never a read, and an error item never reads ok', () => {
  const m = decodeGraphqlRequest(view([{}, QUERY]))
  assert.ok(m)
  assert.equal(m.opId, 'gql:batch:[gql:truncated|gql:query:me]')
  assert.equal(m.isReadOperation, false)
  const d = protoReq([{}, QUERY])
  assert.equal(d.transport, 'graphql')
  const r = decodeProtocolResponse(d, {
    status: 200,
    headers: JSON_HDR,
    json: [{ errors: [{ message: 'bad' }] }, { data: { me: { id: 'u-1' } } }],
  })
  assert.notEqual(r.outcome, 'ok')
})

test('mixed batch with an undecodable document member stays GraphQL and fails that slot closed', () => {
  const m = decodeGraphqlRequest(view([MUTATION, { query: 'not a graphql document {' }]))
  assert.ok(m)
  assert.equal(m.opId, 'gql:batch:[gql:mutation:deleteUser|gql:truncated]')
  assert.equal(m.isReadOperation, false)
})

test('a JSON array with no GraphQL member stays REST', () => {
  assert.equal(decodeGraphqlRequest(view([{ name: 'a' }, { name: 'b' }])), null)
  assert.equal(protoReq([{ name: 'a' }, { name: 'b' }]).transport, 'rest')
  // A REST search `query` term that is no GraphQL document never anchors the batch either.
  assert.equal(decodeGraphqlRequest(view([{ query: 'red shoes' }, { name: 'b' }])), null)
  // A non-array body with no envelope stays REST.
  assert.equal(decodeGraphqlRequest(view({ name: 'a' })), null)
})

test('well-formed batch [op1, op2] keeps its exact opIds and outcome', () => {
  const m = decodeGraphqlRequest(view([MUTATION, QUERY]))
  assert.ok(m)
  assert.equal(m.opId, 'gql:batch:[gql:mutation:deleteUser|gql:query:me]')
  assert.deepEqual(m.subOperations, ['gql:mutation:deleteUser', 'gql:query:me'])
  assert.equal(m.isReadOperation, false)
  const reads = decodeGraphqlRequest(view([QUERY, QUERY]))
  assert.equal(reads?.isReadOperation, true)
  const denied = decodeGraphqlResponse({
    status: 200,
    headers: JSON_HDR,
    json: [{ data: { deleteUser: null }, ...FORBIDDEN }, { data: { me: { id: 'u-1' } } }],
  })
  assert.equal(denied.outcome, 'denied')
  const ok = decodeGraphqlResponse({
    status: 200,
    headers: JSON_HDR,
    json: [{ data: { deleteUser: { id: 'u-2' } } }, { data: { me: { id: 'u-1' } } }],
  })
  assert.equal(ok.outcome, 'ok')
})
