/**
 * Lossy identity keys §6 (`c60-0b80f552b8`): a repeated URL `?query=` key folds last-wins in the request view, so a
 * POST carrying `?query=<mutation>&query=<read>` beside a body read must never decode as a read. The GraphQL URL
 * carrier conflict now reads `view.query.hasRepeatedKey`; the clean twin (one URL carrier repeating the body document)
 * still decodes as a read.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  decodeProtocolRequest,
  inspectGraphqlRequestSlots,
} from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const READ = 'query { me { id } }'
const WRITE = 'mutation { deleteUser(id: 1) { id } }'
const JSON_CT = { 'content-type': 'application/json' }
const q = (s: string): string => `query=${encodeURIComponent(s)}`
const post = (path: string) =>
  ({ origin: ORIGIN, method: 'POST', path, headers: JSON_CT, body: { query: READ } }) as const

test('a repeated URL ?query= key beside a body read never decodes as a read', () => {
  const req = post(`/graphql?${q(WRITE)}&${q(READ)}`)
  const d = decodeProtocolRequest(req)
  assert.equal(d.transport, 'graphql')
  assert.equal(d.isReadOperation, false)
  assert.equal(d.opId, 'gql:truncated')
  assert.equal(inspectGraphqlRequestSlots(req)![0]!.truncated, true)
  // The same repeat whose last value equals the body document is still two URL readings.
  assert.equal(decodeProtocolRequest(post(`/graphql?${q(READ)}&${q(READ)}`)).isReadOperation, false)
})

test('clean twin: one URL carrier repeating the body document still decodes as a read', () => {
  const req = post(`/graphql?${q(READ)}`)
  const d = decodeProtocolRequest(req)
  assert.equal(d.isReadOperation, true)
  assert.equal(inspectGraphqlRequestSlots(req)![0]!.truncated, false)
})
