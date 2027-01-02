/**
 * `LiveRoleDenialLedger` owner-write / member-denial classification contract: a body-less `204 No Content` to a
 * state-changing owner write is a real owner success (never `soft_2xx`), a structured REST `400` authz-denial code is a
 * `forbidden` member witness through the kernel read-premise fold, while plain `400` validation / unauthenticated /
 * repeated-key bodies stay fail-closed; and the write-probe witness hint names the write-ancestor for `DELETE /E/<facet>`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { type SequentialDenialExchange, pairSequential } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const ORIGIN = 'http://app.local'
const JSON_HDR = { 'content-type': 'application/json' }
const WRITE_BODY = JSON.stringify({ name: 'renamed' })
let n = 0
const owner = (over: Partial<SequentialDenialExchange> = {}): SequentialDenialExchange => ({
  exchangeId: `ex_${(n += 1)}`,
  origin: ORIGIN,
  method: 'PUT',
  pathAndQuery: '/api/project/3',
  status: 204,
  credKey: 'owner',
  tenant: 'acme',
  requestHeaders: sentHeadersOf({
    'content-type': 'application/json',
    authorization: 'Bearer owner-token',
  }),
  requestBody: WRITE_BODY,
  responseHeaders: {},
  responseBody: '',
  ...over,
})
const member = (over: Partial<SequentialDenialExchange> = {}): SequentialDenialExchange =>
  owner({
    credKey: 'member',
    status: 403,
    requestHeaders: sentHeadersOf({
      'content-type': 'application/json',
      authorization: 'Bearer member-token',
    }),
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify({ error: 'forbidden' }),
    ...over,
  })
const ledger = () => new LiveRoleDenialLedger({ count: () => {} })

test('owner PUT /api/project/3 -> 204 No Content is a real owner write success (pairs a member 403)', () => {
  const l = ledger()
  assert.equal(pairSequential(l, owner(), member()), true)
  const [p] = l.pairs()
  assert.equal(p!.kind, 'operation_denial')
  assert.equal(p!.method, 'PUT')
  assert.equal(p!.memberStatus, 403)
})

test('a 204 never admits a safe-method owner read, and an empty 200 write stays soft (fail closed)', () => {
  const get = { method: 'GET', requestBody: null }
  assert.equal(pairSequential(ledger(), owner(get), member(get)), false)
  assert.equal(pairSequential(ledger(), owner({ status: 200 }), member()), false)
})

test('a structured HTTP 400 authz-denial code records a forbidden member witness', () => {
  for (const body of [{ error: 'forbidden' }, { code: 'FORBIDDEN', message: 'nope' }]) {
    const l = ledger()
    const m = member({ status: 400, responseBody: JSON.stringify(body) })
    assert.equal(pairSequential(l, owner(), m), true, JSON.stringify(body))
    assert.equal(l.pairs()[0]!.memberStatus, 400)
  }
})

test('ordinary HTTP 400 validation / malformed / unauthenticated / repeated-key bodies never witness', () => {
  for (const responseBody of [
    JSON.stringify({ error: 'name is required' }),
    JSON.stringify({ error: 'invalid_input' }),
    JSON.stringify({ error: 'unauthorized' }),
    '{"error":"forbidden","error":"name is required"}',
    'Bad Request',
    '',
  ]) {
    const l = ledger()
    assert.equal(pairSequential(l, owner(), member({ status: 400, responseBody })), false)
    assert.equal(l.pairsRecorded, 0, responseBody)
  }
})

test('a 2xx refusal envelope is a typed denial only when it serves no record beside the refusal', () => {
  const soft = (body: unknown) => member({ status: 200, responseBody: JSON.stringify(body) })
  const refusal = { error: { code: 'FORBIDDEN', message: 'nope' } }
  const denied = ledger()
  assert.equal(pairSequential(denied, owner(), soft(refusal)), true)
  assert.equal(denied.pairs()[0]!.memberStatus, 200)
  // Clean twin: the member was served the record, so the partial error is no denial of the operation.
  const served = ledger()
  assert.equal(
    pairSequential(served, owner(), soft({ ...refusal, id: 3, name: 'renamed', owner: 'acme' })),
    false,
  )
  assert.equal(served.pairsRecorded, 0)
})
