/**
 * Proof (P1 candidate batch-op-drop-fail-open): a GraphQL batch with one non-envelope member (`{}`) must not
 * decode as REST and read a per-item FORBIDDEN mutation reply as `ok`. Clean twin: a well-formed batch stays GraphQL.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
} from '../src/server/protocol/operation-ir.ts'

const JSON_HDR = { 'content-type': 'application/json' }
const MUTATION = { query: 'mutation { deleteUser(id: "u-2") { id } }' }
const FORBIDDEN = { errors: [{ message: 'denied', extensions: { code: 'FORBIDDEN' } }] }
const req = (body: unknown) =>
  decodeProtocolRequest({ method: 'POST', path: '/graphql', headers: JSON_HDR, body })
const reply = (body: unknown[]) => ({ status: 200, headers: JSON_HDR, json: body })

test('clean twin: a well-formed GraphQL batch keeps graphql transport and denies a FORBIDDEN item', () => {
  const d = req([MUTATION, { query: 'query { me { id } }' }])
  assert.equal(d.transport, 'graphql')
  const r = decodeProtocolResponse(
    d,
    reply([{ data: { deleteUser: null }, ...FORBIDDEN }, { data: { me: { id: 'u-1' } } }]),
  )
  assert.equal(r.outcome, 'denied')
})

test('a batch with one non-envelope member never reads a FORBIDDEN mutation item as ok', () => {
  const d = req([MUTATION, {}])
  const r = decodeProtocolResponse(
    d,
    reply([{ data: { deleteUser: null }, ...FORBIDDEN }, { errors: [{ message: 'bad' }] }]),
  )
  assert.notEqual(
    r.outcome,
    'ok',
    `transport=${d.transport} key=${d.operationKey} outcome=${r.outcome}`,
  )
  assert.notEqual(
    d.operationKey,
    'POST /graphql',
    'batch mutation identity must not collapse to the bare REST key',
  )
})
